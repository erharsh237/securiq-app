import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ShieldCheck, Printer, Share2, Lock, Copy, Check, AlertCircle } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import './Dashboard.css';

interface ControlRow {
  ruleId: string;
  service: string;
  title: string;
  severity: string;
  soc2: string[];
  cis: string;
  status: string;
}

interface ReportSummary {
  organizationName: string;
  planTier?: string;
  lastScannedAt: string | null;
  securiqScore: number;
  breakdown: {
    totalChecks: number;
    passedChecks: number;
    failedChecks: number;
    criticalFailures: number;
  };
  controls: ControlRow[];
  trustPageAvailable?: boolean;
  trustPageEnabled?: boolean;
  trustSlug?: string | null;
}

export default function ReportPage({ publicMode = false }: { publicMode?: boolean }) {
  const { slug } = useParams<{ slug?: string }>();
  const { user, accessToken, activeOrg, signOut } = useAuth();
  const [report, setReport] = useState<ReportSummary | null>(null);
  const [error, setError] = useState('');
  const [copiedLink, setCopiedLink] = useState(false);

  const loadReport = async () => {
    try {
      if (publicMode && slug) {
        const res = await apiRequest<ReportSummary>(`/api/report/public/${slug}`);
        setReport(res);
        return;
      }
      if (!accessToken || !activeOrg) return;
      const res = await apiRequest<ReportSummary>('/api/report/summary', {
        token: accessToken,
        orgId: activeOrg.id,
      });
      setReport(res);
      setError('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load Buyer Security Report.');
    }
  };

  useEffect(() => {
    loadReport();
  }, [accessToken, activeOrg?.id, publicMode, slug]);

  const handleToggleTrust = async () => {
    if (!accessToken || !activeOrg || !report) return;
    try {
      const res = await apiRequest<{ trustPageEnabled: boolean; trustSlug: string }>(
        '/api/report/trust-toggle',
        {
          method: 'POST',
          token: accessToken,
          orgId: activeOrg.id,
          body: { enabled: !report.trustPageEnabled },
        }
      );
      setReport({
        ...report,
        trustPageEnabled: res.trustPageEnabled,
        trustSlug: res.trustSlug,
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update Trust Link.');
    }
  };

  const handleCopyTrustLink = async () => {
    if (!report?.trustSlug) return;
    const url = `${window.location.origin}/trust/${report.trustSlug}`;
    await navigator.clipboard.writeText(url);
    setCopiedLink(true);
    window.setTimeout(() => setCopiedLink(false), 1800);
  };

  return (
    <div className="sq-page-shell">
      {!publicMode && (
        <header className="sq-topbar sq-no-print">
          <div className="sq-brand">
            <ShieldCheck size={20} />
            <span>SECURIQ</span>
          </div>
          <nav className="sq-nav">
            <Link to="/onboarding" className="sq-nav-link">Onboarding</Link>
            <Link to="/dashboard" className="sq-nav-link">Dashboard</Link>
            <Link to="/report" className="sq-nav-link active">Trust Report</Link>
            {user && (
              <button type="button" className="sq-btn-ghost" onClick={signOut}>
                Sign Out
              </button>
            )}
          </nav>
        </header>
      )}

      <main className="sq-main">
        {!publicMode && (
          <div className="sq-dash-header sq-no-print">
            <div>
              <h1>Buyer Security Summary</h1>
              <p className="sq-muted">
                Unbranded 2-page PDF security summary and shareable Trust Link for enterprise buyers.
              </p>
            </div>
            {report && (
              <div className="sq-oauth-row">
                <button type="button" className="sq-btn-primary" onClick={() => window.print()}>
                  <Printer size={15} />
                  <span>Export 2-Page PDF</span>
                </button>
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="sq-alert sq-alert-warn">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        {report && (
          <>
            {!publicMode && (
              <section className="sq-card sq-no-print">
                <h2><Share2 size={17} /> Shareable Trust Page</h2>
                {report.trustPageAvailable ? (
                  <div className="sq-ext-row">
                    <div>
                      <strong>Status: {report.trustPageEnabled ? 'Live' : 'Disabled'}</strong>
                      {report.trustSlug && (
                        <div className="sq-mono sq-muted">
                          {window.location.origin}/trust/{report.trustSlug}
                        </div>
                      )}
                    </div>
                    <div className="sq-oauth-row">
                      <button type="button" className="sq-btn-secondary" onClick={handleToggleTrust}>
                        {report.trustPageEnabled ? 'Disable Link' : 'Enable Trust Link'}
                      </button>
                      {report.trustPageEnabled && (
                        <button type="button" className="sq-copy-btn" onClick={handleCopyTrustLink}>
                          {copiedLink ? <Check size={14} /> : <Copy size={14} />}
                          <span>{copiedLink ? 'Copied' : 'Copy Link'}</span>
                        </button>
                      )}
                    </div>
                  </div>
                ) : (
                  <p className="sq-muted">
                    <Lock size={14} /> Live hosted Trust Pages and 12-month audit evidence exports are available on the Scale ($399/mo) plan.
                  </p>
                )}
              </section>
            )}

            {/* Page 1: Executive Security Posture */}
            <section className="sq-card sq-print-page">
              <span className="sq-label">Security Posture Summary · Page 1 of 2</span>
              <h2>{report.organizationName} — AWS Security Summary</h2>
              <p className="sq-muted">
                {report.lastScannedAt
                  ? `Last verified: ${new Date(report.lastScannedAt).toLocaleString()}`
                  : 'Pending initial scan'}{' '}
                · Aligned with SOC 2 Trust Services Criteria &amp; CIS AWS Foundations Benchmark v7.1.0
              </p>

              <div className="sq-score-grid">
                <div className="sq-ext-box">
                  <span className="sq-label">Securiq Score</span>
                  <div className="sq-score-value">
                    {report.securiqScore}
                    <span className="sq-score-denom">/100</span>
                  </div>
                </div>
                <div className="sq-ext-box">
                  <span className="sq-label">Controls Passing</span>
                  <div className="sq-metric sq-metric-green">{report.breakdown.passedChecks}</div>
                </div>
                <div className="sq-ext-box">
                  <span className="sq-label">Open Findings</span>
                  <div className="sq-metric sq-metric-amber">{report.breakdown.failedChecks}</div>
                </div>
              </div>
            </section>

            {/* Page 2: Seed Top 10 Control Status & Mapping */}
            <section className="sq-card">
              <span className="sq-label">Control Alignment Matrix · Page 2 of 2</span>
              <h2>Seed Top 10 AWS Controls</h2>
              <div className="sq-table-wrap">
                <table className="sq-table">
                  <thead>
                    <tr>
                      <th>Check</th>
                      <th>Control</th>
                      <th>SOC 2</th>
                      <th>CIS</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.controls.map((c) => (
                      <tr key={c.ruleId}>
                        <td className="sq-mono">{c.ruleId}</td>
                        <td>{c.title}</td>
                        <td>{c.soc2.join(', ')}</td>
                        <td>{c.cis}</td>
                        <td className="sq-mono">{c.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="sq-muted">
                Note: This summary reflects automated read-only AWS posture checks and is not a formal SOC 2 CPA attestation.
              </p>
            </section>
          </>
        )}
      </main>
    </div>
  );
}
