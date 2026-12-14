import { collectCloudTrailData } from '../collectors/cloudtrailCollector';
import { collectEc2RegionData } from '../collectors/ec2Collector';
import { collectIamData } from '../collectors/iamCollector';
import { collectRdsRegionData } from '../collectors/rdsCollector';
import { collectS3Data } from '../collectors/s3Collector';
import { assumeReadOnlyRole, extractAwsAccountId, getEnabledRegions } from '../config/awsClient';
import { getSupabaseAdmin } from '../config/supabase';
import type { PlanTier } from '../middleware/auth';
import { SEED_TOP_10_RULES, type EvaluatedFinding, type RuleId } from '../models/Finding';
import { evaluateEncryptionAndRdsChecks } from '../scanners/encryptionScanner';
import { evaluateIamChecks } from '../scanners/iamScanner';
import { evaluateLoggingChecks } from '../scanners/loggingScanner';
import { evaluateS3Checks } from '../scanners/s3Scanner';
import { evaluateSecurityGroupChecks } from '../scanners/sgScanner';
import { calculateSecuriqScore } from './scoring';

export async function runFullEvaluationForCredentials(params: {
  roleArn: string;
  externalId: string;
  defaultRegion?: string;
}): Promise<EvaluatedFinding[]> {
  const defaultRegion = params.defaultRegion || process.env.AWS_REGION || 'us-east-1';
  const accountId = extractAwsAccountId(params.roleArn) || '000000000000';
  const credentials = await assumeReadOnlyRole({
    roleArn: params.roleArn,
    externalId: params.externalId,
    region: defaultRegion,
  });

  const regions = await getEnabledRegions(credentials, defaultRegion);

  const [iamData, s3Data, ec2Regions, rdsByRegion, trails] = await Promise.all([
    collectIamData(credentials, accountId),
    collectS3Data(credentials, accountId, defaultRegion),
    Promise.all(regions.map((r) => collectEc2RegionData(credentials, accountId, r))),
    Promise.all(regions.map((r) => collectRdsRegionData(credentials, accountId, r))),
    collectCloudTrailData(credentials, defaultRegion),
  ]);

  const rdsInstances = rdsByRegion.flat();

  return [
    ...evaluateIamChecks(iamData),
    ...evaluateS3Checks(s3Data),
    ...evaluateSecurityGroupChecks(ec2Regions),
    ...evaluateEncryptionAndRdsChecks({ accountId, ec2Regions, rdsInstances }),
    ...evaluateLoggingChecks(accountId, trails),
  ];
}

async function sendSlackCriticalRegressionAlert(params: {
  webhookUrl: string;
  orgName: string;
  awsAccountAlias: string;
  newCriticals: EvaluatedFinding[];
}) {
  if (!params.webhookUrl || params.newCriticals.length === 0) return;
  try {
    const lines = params.newCriticals
      .slice(0, 5)
      .map(
        (f) =>
          `• *${f.ruleId}* (${SEED_TOP_10_RULES[f.ruleId]?.title || f.ruleId}): \`${f.resourceArn}\``
      )
      .join('\n');

    await fetch(params.webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `🚨 *Securiq CRITICAL Regression Alert* (${params.orgName} / ${params.awsAccountAlias})\n${lines}`,
      }),
    });
  } catch {
    // Non-fatal webhook delivery error
  }
}

export async function executeAccountScan(params: {
  orgId: string;
  orgName: string;
  planTier: PlanTier;
  awsAccountId: string;
  triggerType: 'manual' | 'scheduled' | 'verify_fix';
  targetRuleId?: RuleId;
  targetResourceArn?: string;
}) {
  const admin = getSupabaseAdmin();

  const { data: account, error: acctErr } = await admin
    .from('aws_accounts')
    .select('id, org_id, alias, role_arn, external_id')
    .eq('id', params.awsAccountId)
    .eq('org_id', params.orgId)
    .single();

  if (acctErr || !account) {
    throw Object.assign(new Error('AWS account not found in your organization.'), { status: 404 });
  }

  // Enforce Free plan 1-month (30-day) cooldown after 1 manual scan
  if (params.planTier === 'free' && params.triggerType === 'manual') {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);

    const { data: recentScans } = await admin
      .from('scan_runs')
      .select('id, started_at')
      .eq('aws_account_id', account.id)
      .eq('trigger_type', 'manual')
      .gte('started_at', thirtyDaysAgo.toISOString())
      .order('started_at', { ascending: false })
      .limit(1);

    const lastScan = recentScans?.[0];
    if (lastScan) {
      const nextAvailable = new Date(
        new Date(lastScan.started_at).getTime() + 30 * 24 * 60 * 60 * 1000
      ).toISOString();
      throw Object.assign(
        new Error(
          `Free plan includes 1 manual scan per month. Next scan unlocks on ${new Date(
            nextAvailable
          ).toLocaleDateString()}, or upgrade to Seed for daily scans.`
        ),
        { status: 403, code: 'PLAN_LIMIT_REACHED', cooldownUntil: nextAvailable }
      );
    }
  }

  const { data: scanRun, error: runInsertErr } = await admin
    .from('scan_runs')
    .insert({
      aws_account_id: account.id,
      trigger_type: params.triggerType,
      status: 'running',
    })
    .select('id, started_at')
    .single();

  if (runInsertErr || !scanRun) {
    throw new Error('Failed to create scan run record.');
  }

  try {
    let evaluated = await runFullEvaluationForCredentials({
      roleArn: account.role_arn,
      externalId: account.external_id,
    });

    if (params.triggerType === 'verify_fix' && params.targetRuleId && params.targetResourceArn) {
      const targeted = evaluated.filter(
        (e) => e.ruleId === params.targetRuleId && e.resourceArn === params.targetResourceArn
      );
      if (targeted.length > 0) {
        evaluated = targeted;
      }
    }

    // Load existing findings to detect newly introduced CRITICAL regressions & resolutions
    const { data: existingRows } = await admin
      .from('findings')
      .select('rule_id, resource_arn, status')
      .eq('aws_account_id', account.id);

    const existingStatusMap = new Map<string, string>();
    for (const row of existingRows || []) {
      existingStatusMap.set(`${row.rule_id}::${row.resource_arn}`, row.status);
    }

    const nowIso = new Date().toISOString();
    const newCriticals: EvaluatedFinding[] = [];

    for (const f of evaluated) {
      const key = `${f.ruleId}::${f.resourceArn}`;
      const prevStatus = existingStatusMap.get(key);

      if (
        f.status === 'FAIL' &&
        SEED_TOP_10_RULES[f.ruleId]?.severity === 'CRITICAL' &&
        prevStatus !== 'FAIL'
      ) {
        newCriticals.push(f);
      }

      const resolvedAt = f.status === 'PASS' ? nowIso : null;

      await admin.from('findings').upsert(
        {
          aws_account_id: account.id,
          last_scan_id: scanRun.id,
          rule_id: f.ruleId,
          resource_arn: f.resourceArn,
          region: f.region,
          status: f.status,
          raw_config: f.rawConfig,
          resolved_at: resolvedAt,
        },
        { onConflict: 'aws_account_id,rule_id,resource_arn' }
      );
    }

    // Recompute full account score from all persisted findings
    const { data: allFindings } = await admin
      .from('findings')
      .select('rule_id, status')
      .eq('aws_account_id', account.id);

    const scoreBreakdown = calculateSecuriqScore(
      (allFindings || []).map((r) => ({
        ruleId: r.rule_id as RuleId,
        status: r.status as 'FAIL' | 'PASS' | 'SUPPRESSED',
      }))
    );

    await admin
      .from('scan_runs')
      .update({
        status: 'completed',
        securiq_score: scoreBreakdown.score,
        completed_at: nowIso,
      })
      .eq('id', scanRun.id);

    await admin
      .from('aws_accounts')
      .update({ last_scanned_at: nowIso, status: 'connected' })
      .eq('id', account.id);

    if ((params.planTier === 'seed' || params.planTier === 'scale') && newCriticals.length > 0) {
      const { data: orgRow } = await admin
        .from('organizations')
        .select('slack_webhook_url')
        .eq('id', params.orgId)
        .single();

      if (orgRow?.slack_webhook_url) {
        await sendSlackCriticalRegressionAlert({
          webhookUrl: orgRow.slack_webhook_url,
          orgName: params.orgName,
          awsAccountAlias: account.alias,
          newCriticals,
        });
      }
    }

    return {
      scanRunId: scanRun.id,
      score: scoreBreakdown.score,
      breakdown: scoreBreakdown,
      evaluatedCount: evaluated.length,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Scan execution failed.';
    await admin
      .from('scan_runs')
      .update({
        status: 'failed',
        error_message: message,
        completed_at: new Date().toISOString(),
      })
      .eq('id', scanRun.id);

    throw err;
  }
}
