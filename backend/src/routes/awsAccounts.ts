import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { assumeReadOnlyRole, extractAwsAccountId } from '../config/awsClient';
import { getSupabaseAdmin } from '../config/supabase';
import { requireAuth, type AuthenticatedRequest, type PlanTier } from '../middleware/auth';
import {
  buildCloudFormationQuickCreateUrl,
  buildCloudFormationTemplate,
  validateCloudFormationTemplate,
  VERIFIED_COLLECTOR_PERMISSIONS,
} from '../services/cloudformation';

const router = Router();

const PLAN_ACCOUNT_LIMITS: Record<PlanTier, number> = {
  free: 1,
  seed: 3,
  scale: Number.POSITIVE_INFINITY,
};

const connectSchema = z.object({
  alias: z.string().trim().min(1).max(60).default('Primary AWS'),
  roleArn: z
    .string()
    .trim()
    .regex(/^arn:aws:iam::\d{12}:role\/.+$/, 'Must be a valid IAM Role ARN'),
  externalId: z.string().uuid('Must be a valid UUIDv4 ExternalId'),
});

/**
 * Public CloudFormation YAML endpoint for AWS Quick-Create URLs.
 */
router.get('/cloudformation.yaml', (_req: Request, res: Response) => {
  const accountId = process.env.SECURIQ_AWS_ACCOUNT_ID || '123456789012';
  const yaml = buildCloudFormationTemplate(accountId);
  const validation = validateCloudFormationTemplate(yaml);

  if (!validation.valid) {
    return res.status(500).json({ error: 'Invalid CloudFormation template configuration.' });
  }

  res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
  return res.send(yaml);
});

/**
 * GET /api/aws/onboarding
 * Generates a server-side UUIDv4 ExternalId and validated CloudFormation Quick-Create URL.
 */
router.get('/onboarding', requireAuth, (req: AuthenticatedRequest, res: Response) => {
  const externalId = crypto.randomUUID();
  const securiqAwsAccountId = process.env.SECURIQ_AWS_ACCOUNT_ID || '123456789012';
  const region = process.env.AWS_REGION || 'us-east-1';
  const yaml = buildCloudFormationTemplate(securiqAwsAccountId);
  const validation = validateCloudFormationTemplate(yaml);

  if (!validation.valid) {
    return res.status(500).json({
      error: 'CloudFormation template failed security validation.',
      details: validation.errors,
    });
  }

  const baseUrl = `${req.protocol}://${req.get('host')}`;
  const templateUrl = `${baseUrl}/api/aws/cloudformation.yaml`;
  const quickCreateUrl = buildCloudFormationQuickCreateUrl({
    templateUrl,
    externalId,
    region,
  });

  return res.json({
    orgId: req.auth!.orgId,
    externalId,
    quickCreateUrl,
    templateUrl,
    requiredPermissions: VERIFIED_COLLECTOR_PERMISSIONS,
    templateValid: true,
  });
});

/**
 * GET /api/aws/accounts
 * Lists AWS accounts scoped strictly to the authenticated user's organization.
 */
router.get('/accounts', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const admin = getSupabaseAdmin();
  const { data, error } = await admin
    .from('aws_accounts')
    .select('id, org_id, aws_account_id, alias, role_arn, external_id, status, last_scanned_at, created_at')
    .eq('org_id', req.auth!.orgId)
    .order('created_at', { ascending: false });

  if (error) {
    return res.status(500).json({ error: 'Failed to load AWS accounts.' });
  }

  return res.json({ accounts: data || [] });
});

/**
 * POST /api/aws/connect
 * Validates subscription account limit + STS AssumeRole with ExternalId, then saves the connection.
 */
router.post('/connect', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const parsed = connectSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid AWS connection payload.', details: parsed.error.flatten() });
  }

  const { alias, roleArn, externalId } = parsed.data;
  const awsAccountId = extractAwsAccountId(roleArn);
  if (!awsAccountId) {
    return res.status(400).json({ error: 'Unable to parse 12-digit AWS Account ID from RoleArn.' });
  }

  const admin = getSupabaseAdmin();
  const orgId = req.auth!.orgId;
  const maxAccounts = PLAN_ACCOUNT_LIMITS[req.auth!.planTier] ?? 1;

  const { count, error: countErr } = await admin
    .from('aws_accounts')
    .select('id', { count: 'exact', head: true })
    .eq('org_id', orgId);

  if (countErr) {
    return res.status(500).json({ error: 'Failed to verify organization AWS account quota.' });
  }

  if ((count ?? 0) >= maxAccounts) {
    return res.status(403).json({
      code: 'PLAN_LIMIT_REACHED',
      error: `Your ${req.auth!.planTier.toUpperCase()} plan allows up to ${maxAccounts} AWS account(s). Upgrade to connect more.`,
    });
  }

  try {
    await assumeReadOnlyRole({ roleArn, externalId });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'STS AssumeRole validation failed.';
    return res.status(400).json({
      code: 'STS_ASSUME_ROLE_FAILED',
      error: `Could not assume read-only role: ${message}`,
    });
  }

  const { data: created, error: insertErr } = await admin
    .from('aws_accounts')
    .insert({
      org_id: orgId,
      aws_account_id: awsAccountId,
      alias,
      role_arn: roleArn,
      external_id: externalId,
      status: 'connected',
    })
    .select('id, org_id, aws_account_id, alias, role_arn, external_id, status, created_at')
    .single();

  if (insertErr || !created) {
    return res.status(409).json({ error: 'AWS account or ExternalId is already connected.' });
  }

  return res.status(201).json({ account: created });
});

/**
 * DELETE /api/aws/accounts/:id
 * Disconnects an AWS account owned by the authenticated organization.
 */
router.delete('/accounts/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const admin = getSupabaseAdmin();
  const { error, count } = await admin
    .from('aws_accounts')
    .delete({ count: 'exact' })
    .eq('id', req.params.id)
    .eq('org_id', req.auth!.orgId);

  if (error) {
    return res.status(500).json({ error: 'Failed to disconnect AWS account.' });
  }
  if (!count) {
    return res.status(404).json({ error: 'AWS account not found in your organization.' });
  }

  return res.json({ disconnected: true });
});

export default router;
