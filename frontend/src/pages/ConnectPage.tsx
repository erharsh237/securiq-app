import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Cloud,
  ExternalLink,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Copy,
  Check,
  Building2,
} from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import '../pages/Dashboard.css';

interface OnboardingInfo {
  orgId: string;
  externalId: string;
  quickCreateUrl: string;
  templateUrl: string;
  requiredPermissions: string[];
}

interface AwsAccountRow {
  id: string;
  alias: string;
  aws_account_id: string;
  role_arn: string;
  status: string;
  last_scanned_at: string | null;
}

export default function ConnectPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const selectedPlan = searchParams.get('plan') || 'free';
  const {
    user,
    accessToken,
    loading,
    organizations,
    activeOrg,
    selectOrg,
    createOrganization,
    signInWithOAuth,
    signOut,
  } = useAuth();

  const [orgName, setOrgName] = useState('');
  const [onboarding, setOnboarding] = useState<OnboardingInfo | null>(null);
  const [accounts, setAccounts] = useState<AwsAccountRow[]>([]);
  const [alias, setAlias] = useState('Production AWS');
  const [roleArn, setRoleArn] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [copiedId, setCopiedId] = useState(false);

  const loadOnboardingAndAccounts = async () => {
    if (!accessToken || !activeOrg) return;
    try {
      const [onb, accts] = await Promise.all([
        apiRequest<OnboardingInfo>('/api/aws/onboarding', {
          token: accessToken,
          orgId: activeOrg.id,
        }),
        apiRequest<{ accounts: AwsAccountRow[] }>('/api/aws/accounts', {
          token: accessToken,
          orgId: activeOrg.id,
        }),
      ]);
      setOnboarding(onb);
      setAccounts(accts.accounts || []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load AWS onboarding.');
    }
  };

  useEffect(() => {
    loadOnboardingAndAccounts();
  }, [accessToken, activeOrg?.id]);

  const handleCreateOrg = async (e: FormEvent) => {
    e.preventDefault();
    if (!orgName.trim()) return;
    setError('');
    try {
      await createOrganization(orgName.trim());
      setOrgName('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create organization.');
    }
  };

  const handleConnectAws = async (e: FormEvent) => {
    e.preventDefault();
    if (!onboarding || !activeOrg) return;
    setSubmitting(true);
    setError('');
    setSuccess('');

    try {
      await apiRequest('/api/aws/connect', {
        method: 'POST',
        token: accessToken,
        orgId: activeOrg.id,
        body: {
          alias: alias.trim() || 'Primary AWS',
          roleArn: roleArn.trim(),
          externalId: onboarding.externalId,
        },
      });
      setSuccess('Read-only AWS IAM Role validated and connected.');
      setRoleArn('');
      await loadOnboardingAndAccounts();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to validate RoleArn.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyExternalId = async () => {
    if (!onboarding?.externalId) return;
    await navigator.clipboard.writeText(onboarding.externalId);
    setCopiedId(true);
    window.setTimeout(() => setCopiedId(false), 1800);
  };

  if (loading) {
    return <div className="sq-page-shell"><p className="sq-muted">Loading session...</p></div>;
  }

  return (
    <div className="sq-page-shell">
      <header className="sq-topbar">
        <div className="sq-brand">
          <ShieldCheck size={20} />
          <span>SECURIQ</span>
        </div>
        <nav className="sq-nav">
          <Link to="/connect" className="sq-nav-link active">Connect AWS</Link>
          <Link to="/dashboard" className="sq-nav-link">Dashboard</Link>
          <Link to="/report" className="sq-nav-link">Trust Report</Link>
          {user && (
            <button type="button" className="sq-btn-ghost" onClick={signOut}>
              Sign Out
            </button>
          )}
        </nav>
      </header>

      <main className="sq-main">
        <div className="sq-page-head">
          <h1>Connect Your AWS Account (Read-Only)</h1>
          <p>
            Selected onboarding plan: <strong style={{ textTransform: 'uppercase' }}>{selectedPlan}</strong> · No static IAM access keys. Deploy a 1-click CloudFormation stack with a server-locked ExternalId.
          </p>
        </div>

        {error && (
          <div className="sq-alert sq-alert-error">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}
        {success && (
          <div className="sq-alert sq-alert-success">
            <CheckCircle2 size={16} />
            <span>{success}</span>
          </div>
        )}

        {!user ? (
          <section className="sq-card">
            <h2>1. Sign in to get started</h2>
            <p className="sq-muted">Authenticate with Google or GitHub OAuth to create your Securiq workspace.</p>
            <div className="sq-oauth-row">
              <button type="button" className="sq-btn-primary" onClick={() => signInWithOAuth('google')}>
                Continue with Google
              </button>
              <button type="button" className="sq-btn-secondary" onClick={() => signInWithOAuth('github')}>
                Continue with GitHub
              </button>
            </div>
          </section>
        ) : !activeOrg ? (
          <section className="sq-card">
            <h2><Building2 size={18} /> Create Your Organization</h2>
            <form onSubmit={handleCreateOrg} className="sq-form-row">
              <input
                type="text"
                className="sq-input"
                placeholder="e.g. Acme SaaS Inc."
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                required
              />
              <button type="submit" className="sq-btn-primary">Create Organization</button>
            </form>
          </section>
        ) : (
          <div className="sq-connect-grid">
            <section className="sq-card">
              <div className="sq-org-bar">
                <label htmlFor="org-select" className="sq-label">Workspace</label>
                <select
                  id="org-select"
                  className="sq-select"
                  value={activeOrg.id}
                  onChange={(e) => selectOrg(e.target.value)}
                >
                  {organizations.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name} ({o.plan_tier.toUpperCase()})
                    </option>
                  ))}
                </select>
              </div>

              <h2>Step 1: Launch Read-Only Stack in AWS</h2>
              <p className="sq-muted">
                This CloudFormation stack creates <code>SecuriqReadOnlyRole</code> with AWS-managed{' '}
                <code>SecurityAudit</code> and <code>ViewOnlyAccess</code> policies locked to your ExternalId.
              </p>

              {onboarding && (
                <>
                  <div className="sq-ext-box">
                    <span className="sq-label">Server-Generated ExternalId</span>
                    <div className="sq-ext-row">
                      <code className="sq-mono">{onboarding.externalId}</code>
                      <button type="button" className="sq-copy-btn" onClick={handleCopyExternalId}>
                        {copiedId ? <Check size={14} /> : <Copy size={14} />}
                        <span>{copiedId ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>

                  <a
                    href={onboarding.quickCreateUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="sq-btn-primary sq-cfn-link"
                  >
                    <Cloud size={16} />
                    <span>Launch Read-Only Stack in AWS</span>
                    <ExternalLink size={14} />
                  </a>
                </>
              )}
            </section>

            <section className="sq-card">
              <h2>Step 2: Paste Resulting RoleArn</h2>
              <form onSubmit={handleConnectAws} className="sq-form-stack">
                <div>
                  <label htmlFor="aws-alias" className="sq-label">Account Alias</label>
                  <input
                    id="aws-alias"
                    type="text"
                    className="sq-input"
                    value={alias}
                    onChange={(e) => setAlias(e.target.value)}
                    required
                  />
                </div>
                <div>
                  <label htmlFor="aws-role-arn" className="sq-label">IAM Role ARN</label>
                  <input
                    id="aws-role-arn"
                    type="text"
                    className="sq-input sq-mono"
                    placeholder="arn:aws:iam::123456789012:role/SecuriqReadOnlyRole"
                    value={roleArn}
                    onChange={(e) => setRoleArn(e.target.value)}
                    required
                  />
                </div>
                <button type="submit" className="sq-btn-primary" disabled={submitting}>
                  {submitting ? 'Validating STS AssumeRole...' : 'Validate & Connect AWS'}
                </button>
              </form>

              {accounts.length > 0 && (
                <div className="sq-connected-list">
                  <h3>Connected AWS Accounts</h3>
                  {accounts.map((acc) => (
                    <div key={acc.id} className="sq-connected-item">
                      <div>
                        <strong>{acc.alias}</strong>
                        <div className="sq-mono sq-muted">{acc.aws_account_id} · {acc.status}</div>
                      </div>
                      <button
                        type="button"
                        className="sq-btn-secondary"
                        onClick={() => navigate('/dashboard')}
                      >
                        Open Dashboard
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
