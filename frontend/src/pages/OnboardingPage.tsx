import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ShieldCheck,
  KeyRound,
  Building2,
  Cloud,
  ExternalLink,
  Copy,
  Check,
  AlertCircle,
  CheckCircle2,
} from 'lucide-react';
import { z } from 'zod';
import { apiRequest, ApiError, getSupabaseClient } from '../api/client';
import { useAuth } from '../context/AuthContext';
import './Dashboard.css';

const passwordSchema = z
  .string()
  .min(8, 'New password must be at least 8 characters.')
  .regex(/[A-Z]/, 'New password must include an uppercase letter.')
  .regex(/[0-9]/, 'New password must include a number.')
  .regex(/[^A-Za-z0-9]/, 'New password must include a special character.');

interface OnboardingInfo {
  orgId: string;
  externalId: string;
  quickCreateUrl: string;
}

export default function OnboardingPage() {
  const navigate = useNavigate();
  const {
    user,
    accessToken,
    loading,
    activeOrg,
    createOrganization,
    signOut,
  } = useAuth();

  const mustChangePassword = Boolean(user?.user_metadata?.must_change_password);
  const [passwordCleared, setPasswordCleared] = useState(false);

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);

  const [orgName, setOrgName] = useState('');
  const [onboarding, setOnboarding] = useState<OnboardingInfo | null>(null);
  const [alias, setAlias] = useState('Production AWS');
  const [roleArn, setRoleArn] = useState('');
  const [submittingAws, setSubmittingAws] = useState(false);
  const [copiedId, setCopiedId] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const needsPasswordChange = mustChangePassword && !passwordCleared;

  useEffect(() => {
    if (!loading && !user) {
      navigate('/login');
    }
  }, [loading, user, navigate]);

  useEffect(() => {
    if (!accessToken || !activeOrg || needsPasswordChange) return;
    apiRequest<OnboardingInfo>('/api/aws/onboarding', {
      token: accessToken,
      orgId: activeOrg.id,
    })
      .then((res) => setOnboarding(res))
      .catch((err) =>
        setError(err instanceof ApiError ? err.message : 'Failed to load AWS onboarding.')
      );
  }, [accessToken, activeOrg?.id, needsPasswordChange]);

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    const parsed = passwordSchema.safeParse(newPassword);
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message || 'Password does not meet complexity rules.');
      return;
    }

    const supabase = getSupabaseClient();
    if (!supabase) {
      setError('Supabase is not configured.');
      return;
    }

    setSavingPassword(true);
    try {
      const { error: updateErr } = await supabase.auth.updateUser({
        password: newPassword,
        data: { must_change_password: false },
      });
      if (updateErr) {
        setError(updateErr.message);
        return;
      }
      setPasswordCleared(true);
      setSuccess('Password updated. One-time password deactivated.');
      setNewPassword('');
      setConfirmPassword('');
    } catch {
      setError('Failed to update password.');
    } finally {
      setSavingPassword(false);
    }
  };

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
    setSubmittingAws(true);
    setError('');
    setSuccess('');

    try {
      await apiRequest('/api/aws/connect', {
        method: 'POST',
        token: accessToken,
        orgId: activeOrg.id,
        body: {
          alias: alias.trim() || 'Production AWS',
          roleArn: roleArn.trim(),
          externalId: onboarding.externalId,
        },
      });
      navigate('/dashboard');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to validate RoleArn.');
    } finally {
      setSubmittingAws(false);
    }
  };

  const handleCopyExternalId = async () => {
    if (!onboarding?.externalId) return;
    await navigator.clipboard.writeText(onboarding.externalId);
    setCopiedId(true);
    window.setTimeout(() => setCopiedId(false), 1800);
  };

  if (loading) {
    return (
      <div className="sq-page-shell">
        <p className="sq-muted">Loading onboarding...</p>
      </div>
    );
  }

  return (
    <div className="sq-page-shell">
      <header className="sq-topbar">
        <div className="sq-brand">
          <ShieldCheck size={20} />
          <span>SECURIQ</span>
        </div>
        <nav className="sq-nav">
          {!needsPasswordChange && (
            <>
              <Link to="/onboarding" className="sq-nav-link active">Onboarding</Link>
              <Link to="/dashboard" className="sq-nav-link">Dashboard</Link>
              <Link to="/report" className="sq-nav-link">Trust Report</Link>
            </>
          )}
          <button type="button" className="sq-btn-ghost" onClick={signOut}>
            Sign Out
          </button>
        </nav>
      </header>

      <main className="sq-main">
        <div className="sq-page-head">
          <h1>Workspace Onboarding</h1>
          <p className="sq-muted">
            {needsPasswordChange
              ? 'Step 1 of 2: Replace your one-time password before connecting AWS.'
              : 'Connect your AWS account read-only to enter your security dashboard.'}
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

        {needsPasswordChange ? (
          <section className="sq-card" style={{ maxWidth: '520px' }}>
            <h2><KeyRound size={18} /> Step 1: Set Your Permanent Password</h2>
            <p className="sq-muted">
              You signed in with a system-generated one-time password. Choose a new password to secure your account.
            </p>
            <form onSubmit={handlePasswordChange} className="sq-form-stack">
              <div>
                <label htmlFor="new-pw" className="sq-label">New Password</label>
                <input
                  id="new-pw"
                  type="password"
                  className="sq-input"
                  placeholder="Min 8 chars, 1 uppercase, 1 number, 1 symbol"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </div>
              <div>
                <label htmlFor="confirm-pw" className="sq-label">Confirm Password</label>
                <input
                  id="confirm-pw"
                  type="password"
                  className="sq-input"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="sq-btn-primary" disabled={savingPassword}>
                {savingPassword ? 'Updating Password...' : 'Save Password & Continue'}
              </button>
            </form>
          </section>
        ) : !activeOrg ? (
          <section className="sq-card" style={{ maxWidth: '520px' }}>
            <h2><Building2 size={18} /> Create Your Organization</h2>
            <form onSubmit={handleCreateOrg} className="sq-form-stack">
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
              <h2>Step 1: Launch Read-Only Stack in AWS</h2>
              <p className="sq-muted">
                Workspace: <strong>{activeOrg.name}</strong> ({activeOrg.plan_tier.toUpperCase()})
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
                    className="sq-btn-primary"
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
                <button type="submit" className="sq-btn-primary" disabled={submittingAws}>
                  {submittingAws ? 'Validating STS AssumeRole...' : 'Validate & Enter Dashboard'}
                </button>
              </form>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
