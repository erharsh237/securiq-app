import { Router, type Response } from 'express';
import { z } from 'zod';
import { getSupabaseAdmin } from '../config/supabase';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth';
import { executeAccountScan } from '../services/scanService';

const router = Router();

const triggerScanSchema = z.object({
  awsAccountId: z.string().uuid(),
});

/**
 * POST /api/scan
 * Triggers an on-demand read-only AWS scan for an account owned by req.auth.orgId.
 */
router.post('/', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const parsed = triggerScanSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid awsAccountId.', details: parsed.error.flatten() });
  }

  try {
    const result = await executeAccountScan({
      orgId: req.auth!.orgId,
      orgName: req.auth!.orgName,
      planTier: req.auth!.planTier,
      awsAccountId: parsed.data.awsAccountId,
      triggerType: 'manual',
    });

    return res.status(200).json(result);
  } catch (err) {
    const e = err as Error & { status?: number; code?: string; cooldownUntil?: string };
    return res.status(e.status || 500).json({
      code: e.code || 'SCAN_FAILED',
      error: e.message || 'Scan failed.',
      cooldownUntil: e.cooldownUntil || null,
    });
  }
});

/**
 * GET /api/scan/history
 * Returns scan history strictly for AWS accounts belonging to req.auth.orgId.
 */
router.get('/history', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const admin = getSupabaseAdmin();
  const awsAccountId =
    typeof req.query.awsAccountId === 'string' ? req.query.awsAccountId.trim() : null;

  const { data: orgAccounts, error: acctErr } = await admin
    .from('aws_accounts')
    .select('id, alias')
    .eq('org_id', req.auth!.orgId);

  if (acctErr) {
    return res.status(500).json({ error: 'Failed to load organization accounts.' });
  }

  const allowedIds = (orgAccounts || []).map((a) => a.id);
  if (allowedIds.length === 0) {
    return res.json({ scans: [] });
  }

  if (awsAccountId && !allowedIds.includes(awsAccountId)) {
    return res.status(403).json({ error: 'Forbidden: Account does not belong to your organization.' });
  }

  const targetIds = awsAccountId ? [awsAccountId] : allowedIds;

  const { data: scans, error } = await admin
    .from('scan_runs')
    .select('id, aws_account_id, trigger_type, status, securiq_score, error_message, started_at, completed_at')
    .in('aws_account_id', targetIds)
    .order('started_at', { ascending: false })
    .limit(25);

  if (error) {
    return res.status(500).json({ error: 'Failed to load scan history.' });
  }

  return res.json({ scans: scans || [] });
});

export default router;
