import { useEffect, useState } from 'react';
import { X, Copy, Check, RefreshCw, ShieldCheck, AlertCircle } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import type { FindingItem } from './FindingsTable';
import SeverityBadge from './SeverityBadge';

interface FixResponse {
  findingId: string;
  ruleId: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  soc2: string[];
  cis: string;
  resourceArn: string;
  region: string;
  status: string;
  remediation: {
    summary: string;
    terraformHcl: string;
    awsCli: string;
    readOnlyNotice: string;
  };
}

export default function FixDrawer({
  finding,
  accessToken,
  orgId,
  onClose,
  onVerified,
}: {
  finding: FindingItem | null;
  accessToken: string | null;
  orgId: string | null;
  onClose: () => void;
  onVerified: () => void;
}) {
  const [data, setData] = useState<FixResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState('');
  const [copiedField, setCopiedField] = useState<'hcl' | 'cli' | null>(null);
  const [verifyMsg, setVerifyMsg] = useState('');

  useEffect(() => {
    if (!finding || !accessToken || !orgId) return;
    let cancelled = false;
    setLoading(true);
    setError('');
    setVerifyMsg('');
    setData(null);

    apiRequest<FixResponse>(`/api/fix/${finding.id}`, {
      token: accessToken,
      orgId,
    })
      .then((res) => {
        if (!cancelled) setData(res);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof ApiError ? err.message : 'Failed to load remediation.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [finding?.id, accessToken, orgId]);

  if (!finding) return null;

  const handleCopy = async (text: string, which: 'hcl' | 'cli') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(which);
      window.setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Ignore clipboard permission errors
    }
  };

  const handleVerifyFix = async () => {
    setVerifying(true);
    setError('');
    setVerifyMsg('');
    try {
      const res = await apiRequest<{ score: number }>(`/api/fix/${finding.id}/verify`, {
        method: 'POST',
        token: accessToken,
        orgId,
      });
      setVerifyMsg(`Targeted re-scan complete. Updated Securiq Score: ${res.score}/100.`);
      onVerified();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verify Fix re-scan failed.');
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div
      className="sq-drawer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="fix-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="sq-drawer-panel">
        <div className="sq-drawer-header">
          <div>
            <span className="sq-mono sq-drawer-rule">{finding.ruleId}</span>
            <h2 id="fix-drawer-title">{finding.title}</h2>
          </div>
          <button
            type="button"
            className="sq-icon-btn"
            aria-label="Close Fix Drawer"
            onClick={onClose}
          >
            <X size={18} />
          </button>
        </div>

        <div className="sq-drawer-meta">
          <SeverityBadge severity={finding.severity} />
          <span>SOC 2 {finding.soc2.join(', ')}</span>
          <span>{finding.cis}</span>
          <span>Region: {finding.region}</span>
        </div>

        <div className="sq-drawer-arn-box">
          <span className="sq-label">Affected AWS Resource</span>
          <code className="sq-mono">{finding.resourceArn}</code>
        </div>

        {loading && <p className="sq-muted">Loading remediation instructions...</p>}

        {error && (
          <div className="sq-alert sq-alert-error">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        {verifyMsg && (
          <div className="sq-alert sq-alert-success">
            <ShieldCheck size={16} />
            <span>{verifyMsg}</span>
          </div>
        )}

        {data && (
          <>
            <p className="sq-drawer-summary">{data.remediation.summary}</p>
            <p className="sq-readonly-note">{data.remediation.readOnlyNotice}</p>

            <div className="sq-snippet-block">
              <div className="sq-snippet-header">
                <span>Terraform HCL</span>
                <button
                  type="button"
                  className="sq-copy-btn"
                  onClick={() => handleCopy(data.remediation.terraformHcl, 'hcl')}
                >
                  {copiedField === 'hcl' ? <Check size={14} /> : <Copy size={14} />}
                  <span>{copiedField === 'hcl' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <pre className="sq-code-pre">
                <code>{data.remediation.terraformHcl}</code>
              </pre>
            </div>

            <div className="sq-snippet-block">
              <div className="sq-snippet-header">
                <span>AWS CLI</span>
                <button
                  type="button"
                  className="sq-copy-btn"
                  onClick={() => handleCopy(data.remediation.awsCli, 'cli')}
                >
                  {copiedField === 'cli' ? <Check size={14} /> : <Copy size={14} />}
                  <span>{copiedField === 'cli' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <pre className="sq-code-pre">
                <code>{data.remediation.awsCli}</code>
              </pre>
            </div>

            <div className="sq-drawer-actions">
              <button
                type="button"
                className="sq-btn-primary"
                disabled={verifying}
                onClick={handleVerifyFix}
              >
                <RefreshCw size={15} className={verifying ? 'sq-spin' : ''} />
                <span>{verifying ? 'Verifying Resource...' : 'Verify Fix'}</span>
              </button>
            </div>
          </>
        )}
      </aside>
    </div>
  );
}
