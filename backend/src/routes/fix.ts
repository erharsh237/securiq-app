import { Router, type Response } from 'express';
import { getSupabaseAdmin } from '../config/supabase';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth';
import { SEED_TOP_10_RULES, type RuleId, type Severity } from '../models/Finding';
import { generateRemediationForFinding } from '../remediation';
import { executeAccountScan } from '../services/scanService';

const router = Router();
const SEVERITY_ORDER: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

async function loadAuthorizedFinding(findingId: string, orgId: string) {
  const admin = getSupabaseAdmin();
  const { data: finding, error } = await admin
    .from('findings')
    .select('id, aws_account_id, rule_id, resource_arn, region, status, raw_config, aws_accounts!inner(id, org_id)')
    .eq('id', findingId)
    .eq('aws_accounts.org_id', orgId)
    .single();

  if (error || !finding) return null;
  return finding;
}

/**
 * GET /api/fix/:findingId
 * Returns read-only Terraform HCL & AWS CLI remediation snippets.
 * Enforces Free tier limit (top 3 failing findings unlocked only).
 */
router.get('/:findingId', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const findingId = Array.isArray(req.params.findingId)
    ? req.params.findingId[0]
    : req.params.findingId;
  const finding = await loadAuthorizedFinding(findingId, req.auth!.orgId);
  if (!finding) {
    return res.status(404).json({ error: 'Finding not found in your organization.' });
  }

  if (req.auth!.planTier === 'free' && finding.status === 'FAIL') {
    const admin = getSupabaseAdmin();
    const { data: allFails } = await admin
      .from('findings')
      .select('id, rule_id')
      .eq('aws_account_id', finding.aws_account_id)
      .eq('status', 'FAIL');

    const sorted = (allFails || []).sort(
      (a, b) =>
        SEVERITY_ORDER[SEED_TOP_10_RULES[a.rule_id as RuleId]?.severity || 'LOW'] -
        SEVERITY_ORDER[SEED_TOP_10_RULES[b.rule_id as RuleId]?.severity || 'LOW']
    );
    const rank = sorted.findIndex((f) => f.id === finding.id);
    if (rank >= 3) {
      return res.status(403).json({
        code: 'PLAN_LIMIT_REACHED',
        error: 'Upgrade to Seed ($149/mo) to unlock Terraform HCL and AWS CLI remediation for all findings.',
      });
    }
  }

  const ruleId = finding.rule_id as RuleId;
  const meta = SEED_TOP_10_RULES[ruleId];
  const snippets = generateRemediationForFinding({
    ruleId,
    resourceArn: finding.resource_arn,
    region: finding.region,
    rawConfig: (finding.raw_config as Record<string, unknown>) || {},
  });

  return res.json({
    findingId: finding.id,
    ruleId,
    title: meta?.title || ruleId,
    severity: meta?.severity || 'MEDIUM',
    soc2: meta?.soc2 || [],
    cis: meta?.cis || 'CIS AWS v7.1.0',
    resourceArn: finding.resource_arn,
    region: finding.region,
    status: finding.status,
    remediation: snippets,
  });
});

/**
 * POST /api/fix/:findingId/verify
 * Triggers a targeted read-only re-scan of the affected resource.
 */
router.post('/:findingId/verify', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const findingId = Array.isArray(req.params.findingId)
    ? req.params.findingId[0]
    : req.params.findingId;
  const finding = await loadAuthorizedFinding(findingId, req.auth!.orgId);
  if (!finding) {
    return res.status(404).json({ error: 'Finding not found in your organization.' });
  }

  try {
    const result = await executeAccountScan({
      orgId: req.auth!.orgId,
      orgName: req.auth!.orgName,
      planTier: req.auth!.planTier,
      awsAccountId: finding.aws_account_id,
      triggerType: 'verify_fix',
      targetRuleId: finding.rule_id as RuleId,
      targetResourceArn: finding.resource_arn,
    });

    return res.json({
      verified: true,
      ...result,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Verify Fix re-scan failed.';
    return res.status(500).json({ error: message });
  }
});

export default router;
