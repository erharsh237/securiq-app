import crypto from 'node:crypto';
import { getSupabaseAdmin } from '../config/supabase';
import type { PlanTier } from '../middleware/auth';
import { sendPaidOnboardingEmail } from './emailService';

function generateOneTimePassword(): string {
  // Meets strict password rules (upper, lower, digit, special) while staying readable
  const randomPart = crypto.randomBytes(9).toString('base64url');
  return `Sq!${randomPart}9A`;
}

/**
 * Provisions a paid user (Seed / Scale) after verified Razorpay payment:
 * 1. Creates Supabase Auth user with a system-generated one-time password and must_change_password=true
 * 2. Creates their organization at the purchased plan_tier and assigns owner membership
 * 3. Sends automated welcome email via Resend with login link + one-time password
 */
export async function provisionPaidUserAndOrg(params: {
  email: string;
  planTier: Exclude<PlanTier, 'free'>;
  orgName?: string;
}) {
  const admin = getSupabaseAdmin();
  const cleanEmail = params.email.trim().toLowerCase();
  const tempPassword = generateOneTimePassword();

  const { data: createdUser, error: userErr } = await admin.auth.admin.createUser({
    email: cleanEmail,
    password: tempPassword,
    email_confirm: true,
    user_metadata: {
      must_change_password: true,
      provisioned_plan: params.planTier,
    },
  });

  if (userErr || !createdUser?.user) {
    throw new Error(userErr?.message || 'Failed to provision paid user account.');
  }

  const userId = createdUser.user.id;
  const derivedName =
    params.orgName?.trim() ||
    cleanEmail.split('@')[1]?.split('.')[0]?.replace(/[^a-zA-Z0-9]/g, ' ') ||
    'Securiq Workspace';
  const orgName =
    derivedName.charAt(0).toUpperCase() + derivedName.slice(1);
  const slugBase = orgName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '')
    .slice(0, 40);
  const slug = `${slugBase || 'org'}-${crypto.randomBytes(3).toString('hex')}`;

  const { data: org, error: orgErr } = await admin
    .from('organizations')
    .insert({
      name: orgName,
      slug,
      plan_tier: params.planTier,
    })
    .select('id, name, slug, plan_tier')
    .single();

  if (orgErr || !org) {
    throw new Error('User created, but failed to create paid organization.');
  }

  const { error: memberErr } = await admin.from('organization_members').insert({
    org_id: org.id,
    user_id: userId,
    role: 'owner',
  });

  if (memberErr) {
    throw new Error('Organization created, but failed to assign ownership.');
  }

  const appBase = (
    process.env.APP_PUBLIC_URL ||
    process.env.FRONTEND_URL?.split(',')[0] ||
    'http://localhost:5174'
  ).replace(/\/$/, '');

  const emailResult = await sendPaidOnboardingEmail({
    toEmail: cleanEmail,
    tempPassword,
    planTier: params.planTier,
    appLoginUrl: `${appBase}/login`,
  });

  return {
    userId,
    org,
    emailSent: emailResult.sent,
    emailReason: emailResult.reason,
  };
}
