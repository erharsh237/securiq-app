import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { getSupabaseAdmin } from '../config/supabase';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth';
import { SEED_TOP_10_RULES, type RuleId } from '../models/Finding';
import { calculateSecuriqScore } from '../services/scoring';

const router = Router();

async function buildOrgReportPayload(orgId: string) {
  const admin = getSupabaseAdmin();

  const { data: org, error: orgErr } = await admin
    .from('organizations')
    .select('id, name, slug, plan_tier, trust_page_enabled')
    .eq('id', orgId)
    .single();

  if (orgErr || !org) return null;

  const { data: accounts } = await admin
    .from('aws_accounts')
    .select('id, alias, last_scanned_at')
    .eq('org_id', orgId);

  const accountIds = (accounts || []).map((a) => a.id);
  let findings: Array<{ rule_id: string; status: string; resolved_at: string | null }> = [];

  if (accountIds.length > 0) {
    const { data: rows } = await admin
      .from('findings')
      .select('rule_id, status, resolved_at')
      .in('aws_account_id', accountIds);
    findings = rows || [];
  }

  const scoreBreakdown = calculateSecuriqScore(
    findings.map((f) => ({
      ruleId: f.rule_id as RuleId,
      status: f.status as 'FAIL' | 'PASS' | 'SUPPRESSED',
    }))
  );

  const controls = (Object.keys(SEED_TOP_10_RULES) as RuleId[]).map((ruleId) => {
    const meta = SEED_TOP_10_RULES[ruleId];
    const matching = findings.filter((f) => f.rule_id === ruleId);
    const hasFail = matching.some((f) => f.status === 'FAIL');
    const hasPass = matching.some((f) => f.status === 'PASS' || f.status === 'SUPPRESSED');
    return {
      ruleId,
      service: meta.service,
      title: meta.title,
      severity: meta.severity,
      soc2: meta.soc2,
      cis: meta.cis,
      status: matching.length === 0 ? 'NOT_SCANNED' : hasFail ? 'FAIL' : hasPass ? 'PASS' : 'PASS',
    };
  });

  const lastScannedAt =
    (accounts || [])
      .map((a) => a.last_scanned_at)
      .filter(Boolean)
      .sort()
      .pop() || null;

  return {
    org,
    accountCount: accountIds.length,
    lastScannedAt,
    scoreBreakdown,
    controls,
  };
}

/**
 * GET /api/report/summary
 * Returns unbranded 2-page Buyer Security Summary data for Seed & Scale plans.
 */
router.get('/summary', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  if (req.auth!.planTier === 'free') {
    return res.status(403).json({
      code: 'PLAN_LIMIT_REACHED',
      error: 'Upgrade to Seed ($149/mo) to generate the 2-page Buyer Security Summary PDF.',
    });
  }

  const report = await buildOrgReportPayload(req.auth!.orgId);
  if (!report) {
    return res.status(404).json({ error: 'Organization report not found.' });
  }

  const isScale = req.auth!.planTier === 'scale';

  return res.json({
    organizationName: report.org.name,
    planTier: report.org.plan_tier,
    generatedAt: new Date().toISOString(),
    lastScannedAt: report.lastScannedAt,
    awsAccountsConnected: report.accountCount,
    securiqScore: report.scoreBreakdown.score,
    breakdown: report.scoreBreakdown,
    controls: report.controls,
    trustPageAvailable: isScale,
    trustPageEnabled: isScale ? Boolean(report.org.trust_page_enabled) : false,
    trustSlug: isScale ? report.org.slug : null,
    auditEvidenceExportAvailable: isScale,
  });
});

/**
 * POST /api/report/trust-toggle
 * Enables or disables the live shareable Trust Link (Scale plan only).
 */
router.post('/trust-toggle', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  if (req.auth!.planTier !== 'scale') {
    return res.status(403).json({
      code: 'PLAN_LIMIT_REACHED',
      error: 'Live hosted Trust Pages require the Scale ($399/mo) plan.',
    });
  }

  const schema = z.object({ enabled: z.boolean() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid toggle payload.' });
  }

  const admin = getSupabaseAdmin();
  const { data: updated, error } = await admin
    .from('organizations')
    .update({ trust_page_enabled: parsed.data.enabled, updated_at: new Date().toISOString() })
    .eq('id', req.auth!.orgId)
    .select('slug, trust_page_enabled')
    .single();

  if (error || !updated) {
    return res.status(500).json({ error: 'Failed to update Trust Page visibility.' });
  }

  return res.json({
    trustPageEnabled: updated.trust_page_enabled,
    trustSlug: updated.slug,
  });
});

/**
 * GET /api/report/public/:slug
 * Public sanitized Trust Page endpoint (Scale plan + enabled only).
 * Never exposes AWS account IDs, ARNs, or raw configurations.
 */
router.get('/public/:slug', async (req: Request, res: Response) => {
  const slug = Array.isArray(req.params.slug) ? req.params.slug[0] : req.params.slug;
  const admin = getSupabaseAdmin();

  const { data: org, error } = await admin
    .from('organizations')
    .select('id, name, slug, plan_tier, trust_page_enabled')
    .eq('slug', slug)
    .single();

  if (error || !org || org.plan_tier !== 'scale' || !org.trust_page_enabled) {
    return res.status(404).json({ error: 'Trust Page not found or not enabled.' });
  }

  const report = await buildOrgReportPayload(org.id);
  if (!report) {
    return res.status(404).json({ error: 'Trust report unavailable.' });
  }

  return res.json({
    organizationName: org.name,
    securiqScore: report.scoreBreakdown.score,
    lastScannedAt: report.lastScannedAt,
    breakdown: report.scoreBreakdown,
    controls: report.controls,
    disclaimer:
      'Securiq helps organizations identify AWS security gaps and prepare for security reviews; it does not provide formal SOC 2 certification.',
  });
});

export default router;
