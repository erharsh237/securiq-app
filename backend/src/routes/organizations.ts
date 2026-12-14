import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { getSupabaseAdmin, isSupabaseConfigured, verifySupabaseJwt } from '../config/supabase';

const router = Router();

const createOrgSchema = z.object({
  name: z.string().trim().min(2).max(80),
});

async function getVerifiedUser(req: Request, res: Response) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) {
    res.status(401).json({ error: 'Missing Authorization Bearer token.' });
    return null;
  }
  if (!isSupabaseConfigured()) {
    res.status(503).json({
      code: 'SUPABASE_NOT_CONFIGURED',
      error: 'Supabase PostgreSQL and Auth are not configured.',
    });
    return null;
  }
  const user = await verifySupabaseJwt(token);
  if (!user) {
    res.status(401).json({ error: 'Invalid or expired session token.' });
    return null;
  }
  return user;
}

/**
 * GET /api/organizations
 * Returns organizations the authenticated user belongs to.
 */
router.get('/', async (req: Request, res: Response) => {
  const user = await getVerifiedUser(req, res);
  if (!user) return;

  const admin = getSupabaseAdmin();
  const { data, error } = await admin
    .from('organization_members')
    .select('role, organizations(id, name, slug, plan_tier, created_at)')
    .eq('user_id', user.id);

  if (error) {
    return res.status(500).json({ error: 'Failed to load organizations.' });
  }

  return res.json({ organizations: data || [] });
});

/**
 * POST /api/organizations
 * Creates a new organization and assigns the authenticated user as 'owner'.
 */
router.post('/', async (req: Request, res: Response) => {
  const user = await getVerifiedUser(req, res);
  if (!user) return;

  const parsed = createOrgSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid organization name.', details: parsed.error.flatten() });
  }

  const slugBase = parsed.data.name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '')
    .slice(0, 40);
  const slug = `${slugBase || 'org'}-${Math.random().toString(36).slice(2, 7)}`;

  const admin = getSupabaseAdmin();
  const { data: org, error: orgError } = await admin
    .from('organizations')
    .insert({ name: parsed.data.name, slug, plan_tier: 'free' })
    .select('id, name, slug, plan_tier, created_at')
    .single();

  if (orgError || !org) {
    return res.status(500).json({ error: 'Failed to create organization.' });
  }

  const { error: memberError } = await admin
    .from('organization_members')
    .insert({ org_id: org.id, user_id: user.id, role: 'owner' });

  if (memberError) {
    return res.status(500).json({ error: 'Failed to assign organization ownership.' });
  }

  return res.status(201).json({ organization: org });
});

export default router;
