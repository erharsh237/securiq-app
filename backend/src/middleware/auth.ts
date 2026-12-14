import type { Request, Response, NextFunction } from 'express';
import { getSupabaseAdmin, isSupabaseConfigured, verifySupabaseJwt } from '../config/supabase';

export type PlanTier = 'free' | 'seed' | 'scale';
export type OrgRole = 'owner' | 'admin' | 'member';

export interface AuthenticatedRequest extends Request {
  auth?: {
    userId: string;
    email: string;
    orgId: string;
    orgName: string;
    planTier: PlanTier;
    role: OrgRole;
  };
}

/**
 * Server-side authentication & multi-tenant RBAC middleware.
 * Never trusts org_id from request body/headers without verifying membership in organization_members.
 */
export async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';

  if (!token) {
    return res.status(401).json({ error: 'Missing Authorization Bearer token.' });
  }

  if (!isSupabaseConfigured()) {
    return res.status(503).json({
      code: 'SUPABASE_NOT_CONFIGURED',
      error: 'Supabase PostgreSQL and Auth are not configured on this server.',
    });
  }

  try {
    const user = await verifySupabaseJwt(token);
    if (!user) {
      return res.status(401).json({ error: 'Invalid or expired session token.' });
    }

    const admin = getSupabaseAdmin();
    const requestedOrgId =
      typeof req.headers['x-org-id'] === 'string' ? req.headers['x-org-id'].trim() : undefined;

    let query = admin
      .from('organization_members')
      .select('org_id, role, organizations(id, name, plan_tier)')
      .eq('user_id', user.id);

    if (requestedOrgId) {
      query = query.eq('org_id', requestedOrgId);
    }

    const { data: memberships, error } = await query.limit(1);
    if (error) {
      return res.status(500).json({ error: 'Failed to resolve organization membership.' });
    }

    const membership = memberships?.[0];
    if (!membership || !membership.organizations) {
      return res.status(403).json({
        code: 'NO_ORG_MEMBERSHIP',
        error: requestedOrgId
          ? 'Forbidden: You do not belong to the requested organization.'
          : 'No organization found for this user. Create an organization first.',
      });
    }

    const org = Array.isArray(membership.organizations)
      ? membership.organizations[0]
      : membership.organizations;

    req.auth = {
      userId: user.id,
      email: user.email || '',
      orgId: org.id,
      orgName: org.name,
      planTier: (org.plan_tier as PlanTier) || 'free',
      role: (membership.role as OrgRole) || 'member',
    };

    return next();
  } catch {
    return res.status(401).json({ error: 'Authentication verification failed.' });
  }
}
