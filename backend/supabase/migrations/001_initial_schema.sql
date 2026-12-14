-- Securiq v1.0 MVP Initial PostgreSQL Schema & Row-Level Security (Supabase)
-- Core Tables: organizations, aws_accounts, scan_runs, compliance_rules, findings
-- Supporting Multi-Tenant RBAC Table: organization_members

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Organizations
CREATE TABLE IF NOT EXISTS public.organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL CHECK (char_length(trim(name)) >= 2),
  slug TEXT UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'seed', 'scale')),
  razorpay_customer_id TEXT,
  razorpay_subscription_id TEXT,
  slack_webhook_url TEXT,
  trust_page_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Organization Memberships (Server-Side Tenant RBAC)
CREATE TABLE IF NOT EXISTS public.organization_members (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'admin', 'member')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_org_members_user_id ON public.organization_members(user_id);
CREATE INDEX IF NOT EXISTS idx_org_members_org_id ON public.organization_members(org_id);

-- 2. AWS Accounts
CREATE TABLE IF NOT EXISTS public.aws_accounts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  aws_account_id TEXT CHECK (aws_account_id IS NULL OR aws_account_id ~ '^[0-9]{12}$'),
  alias TEXT NOT NULL DEFAULT 'Primary AWS',
  role_arn TEXT NOT NULL CHECK (role_arn ~ '^arn:aws:iam::[0-9]{12}:role/.+$'),
  external_id UUID NOT NULL DEFAULT gen_random_uuid(),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'connected', 'error', 'disconnected')),
  last_scanned_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, aws_account_id),
  UNIQUE (external_id)
);

CREATE INDEX IF NOT EXISTS idx_aws_accounts_org_id ON public.aws_accounts(org_id);

-- 3. Scan Runs
CREATE TABLE IF NOT EXISTS public.scan_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  aws_account_id UUID NOT NULL REFERENCES public.aws_accounts(id) ON DELETE CASCADE,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('manual', 'scheduled', 'verify_fix')),
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  securiq_score INTEGER CHECK (securiq_score IS NULL OR (securiq_score >= 0 AND securiq_score <= 100)),
  error_message TEXT,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_account_started ON public.scan_runs(aws_account_id, started_at DESC);

-- 4. Compliance Rules (Seed Top 10)
CREATE TABLE IF NOT EXISTS public.compliance_rules (
  id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  remediation_steps TEXT NOT NULL,
  frameworks JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- 5. Findings
CREATE TABLE IF NOT EXISTS public.findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  aws_account_id UUID NOT NULL REFERENCES public.aws_accounts(id) ON DELETE CASCADE,
  last_scan_id UUID REFERENCES public.scan_runs(id) ON DELETE SET NULL,
  rule_id TEXT NOT NULL REFERENCES public.compliance_rules(id) ON DELETE RESTRICT,
  resource_arn TEXT NOT NULL,
  region TEXT NOT NULL DEFAULT 'global',
  status TEXT NOT NULL CHECK (status IN ('FAIL', 'PASS', 'SUPPRESSED')),
  raw_config JSONB NOT NULL DEFAULT '{}'::jsonb,
  first_detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  UNIQUE (aws_account_id, rule_id, resource_arn)
);

CREATE INDEX IF NOT EXISTS idx_findings_account_status ON public.findings(aws_account_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON public.findings(rule_id);

-- Tenant Isolation Helper & Row-Level Security (RLS)
CREATE OR REPLACE FUNCTION public.is_org_member(target_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.organization_members m
    WHERE m.org_id = target_org_id
      AND m.user_id = auth.uid()
  );
$$;

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.aws_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.compliance_rules ENABLE ROW LEVEL SECURITY;

-- Policies: Users can only access rows belonging to organizations they are members of
CREATE POLICY "org_member_select_organizations" ON public.organizations
  FOR SELECT USING (public.is_org_member(id));

CREATE POLICY "org_member_select_members" ON public.organization_members
  FOR SELECT USING (user_id = auth.uid() OR public.is_org_member(org_id));

CREATE POLICY "org_member_all_aws_accounts" ON public.aws_accounts
  FOR ALL USING (public.is_org_member(org_id))
  WITH CHECK (public.is_org_member(org_id));

CREATE POLICY "org_member_select_scan_runs" ON public.scan_runs
  FOR SELECT USING (
    EXISTS (
      SELECT 1 FROM public.aws_accounts a
      WHERE a.id = scan_runs.aws_account_id
        AND public.is_org_member(a.org_id)
    )
  );

CREATE POLICY "org_member_select_findings" ON public.findings
  FOR SELECT USING (
    EXISTS (
      SELECT 1 FROM public.aws_accounts a
      WHERE a.id = findings.aws_account_id
        AND public.is_org_member(a.org_id)
    )
  );

CREATE POLICY "authenticated_read_compliance_rules" ON public.compliance_rules
  FOR SELECT USING (auth.role() = 'authenticated' OR auth.role() = 'service_role');

-- Seed Top 10 AWS Compliance Rules (Idempotent)
INSERT INTO public.compliance_rules (id, service, title, severity, remediation_steps, frameworks) VALUES
  ('IAM-01', 'IAM', 'Root account MFA enabled & zero active root access keys', 'CRITICAL', 'Enable hardware or virtual MFA on the AWS root account and delete all active root access keys.', '{"soc2": ["CC6.1"], "cis_aws": "v7.1.0"}'::jsonb),
  ('IAM-02', 'IAM', 'No IAM users with AdministratorAccess without MFA', 'CRITICAL', 'Enable MFA for every IAM user with AdministratorAccess or migrate them to AWS IAM Identity Center.', '{"soc2": ["CC6.1"], "cis_aws": "v7.1.0"}'::jsonb),
  ('IAM-03', 'IAM', 'No unused IAM access keys older than 90 days', 'HIGH', 'Deactivate and delete IAM access keys that have not been used in over 90 days.', '{"soc2": ["CC6.2"], "cis_aws": "v7.1.0"}'::jsonb),
  ('S3-01', 'S3', 'Account-level & bucket-level Block Public Access enabled', 'CRITICAL', 'Enable all four Block Public Access settings at both the AWS account level and individual bucket level.', '{"soc2": ["CC6.1"], "cis_aws": "v7.1.0"}'::jsonb),
  ('S3-02', 'S3', 'Default server-side encryption (SSE-S3 or KMS) enabled on all buckets', 'MEDIUM', 'Configure default bucket encryption using AES256 (SSE-S3) or aws:kms.', '{"soc2": ["CC6.7"], "cis_aws": "v7.1.0"}'::jsonb),
  ('EC2-01', 'EC2', 'No Security Groups open to 0.0.0.0/0 on ports 22, 3389, 5432, or 3306', 'CRITICAL', 'Restrict ingress rules on SSH, RDP, PostgreSQL, and MySQL to trusted VPC CIDRs or use SSM Session Manager.', '{"soc2": ["CC6.6"], "cis_aws": "v7.1.0"}'::jsonb),
  ('EC2-02', 'EC2', 'EBS default encryption enabled per active region', 'MEDIUM', 'Enable EBS encryption by default in each active AWS region.', '{"soc2": ["CC6.7"], "cis_aws": "v7.1.0"}'::jsonb),
  ('RDS-01', 'RDS', 'RDS instances are not PubliclyAccessible', 'CRITICAL', 'Modify RDS instances to disable PubliclyAccessible and place DB subnet groups in private VPC subnets.', '{"soc2": ["CC6.6"], "cis_aws": "v7.1.0"}'::jsonb),
  ('RDS-02', 'RDS', 'RDS automated backups and encryption at rest enabled', 'HIGH', 'Enable automated backups (retention >= 7 days) and KMS storage encryption on RDS instances.', '{"soc2": ["A1.2"], "cis_aws": "v7.1.0"}'::jsonb),
  ('LOG-01', 'CloudTrail', 'Multi-region CloudTrail logging active and writing to S3', 'HIGH', 'Create an active multi-region CloudTrail trail with global service events and S3 delivery.', '{"soc2": ["CC7.2"], "cis_aws": "v7.1.0"}'::jsonb)
ON CONFLICT (id) DO UPDATE SET
  service = EXCLUDED.service,
  title = EXCLUDED.title,
  severity = EXCLUDED.severity,
  remediation_steps = EXCLUDED.remediation_steps,
  frameworks = EXCLUDED.frameworks;
