import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, AlertCircle, Clock, Lock } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import FindingsTable, { type FindingItem } from '../components/FindingsTable';
import FixDrawer from '../components/FixDrawer';
import ScanButton from '../components/ScanButton';
import { useAuth } from '../context/AuthContext';
import './Dashboard.css';

interface FindingsResponse {
  planTier: 'free' | 'seed' | 'scale';
  account?: { id: string; alias: string; aws_account_id: string };
  securiqScore: number | null;
  lastScannedAt: string | null;
  freeCooldownUntil?: string | null;
  lockedCount: number;
  criticalBlockers: FindingItem[];
  complianceGaps: FindingItem[];
  passingControls: FindingItem[];
}

interface ScanRunRow {
  id: string;
  trigger_type: string;
  status: string;
  securiq_score: number | null;
  started_at: string;
  completed_at: string | null;
}

export default function Dashboard() {
  const { user, accessToken, activeOrg, signOut } = useAuth();
  const [data, setData] = useState<FindingsResponse | null>(null);
  const [history, setHistory] = useState<ScanRunRow[]>([]);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);

  const loadDashboard = async () => {
    if (!accessToken || !activeOrg) return;
    try {
      const [findingsRes, historyRes] = await Promise.all([
        apiRequest<FindingsResponse>('/api/findings', {
          token: accessToken,
          orgId: activeOrg.id,
        }),
        apiRequest<{ scans: ScanRunRow[] }>('/api/scan/history', {
          token: accessToken,
          orgId: activeOrg.id,
        }),
      ]);
      setData(findingsRes);
      setHistory(historyRes.scans || []);
      setError('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load dashboard.');
    }
  };

  useEffect(() => {
    loadDashboard();
  }, [accessToken, activeOrg?.id]);

  const handleRunScan = async () => {
    if (!data?.account?.id || !accessToken || !activeOrg) return;
    setScanning(true);
    setError('');
    try {
      await apiRequest('/api/scan', {
        method: 'POST',
        token: accessToken,
        orgId: activeOrg.id,
        body: { awsAccountId: data.account.id },
      });
      await loadDashboard();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Scan failed.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="sq-page-shell">
      <header className="sq-topbar">
        <div className="sq-brand">
          <ShieldCheck size={20} />
          <span>SECURIQ</span>
        </div>
        <nav className="sq-nav">
          <Link to="/onboarding" className="sq-nav-link">Onboarding</Link>
          <Link to="/dashboard" className="sq-nav-link active">Dashboard</Link>
          <Link to="/report" className="sq-nav-link">Trust Report</Link>
          {user && (
            <button type="button" className="sq-btn-ghost" onClick={signOut}>
              Sign Out
            </button>
          )}
        </nav>
      </header>

      <main className="sq-main">
        <div className="sq-dash-header">
          <div>
            <h1>{activeOrg?.name || 'Securiq'} Security Posture</h1>
            <p className="sq-muted">
              {data?.account
                ? `${data.account.alias} (${data.account.aws_account_id}) · Plan: ${data.planTier.toUpperCase()}`
                : 'Connect an AWS account to run your first Seed Top 10 scan.'}
            </p>
          </div>

          <div className="sq-dash-actions">
            {data?.account ? (
              <ScanButton
                loading={scanning}
                disabled={Boolean(data.freeCooldownUntil)}
                onClick={handleRunScan}
              />
            ) : (
              <Link to="/onboarding" className="sq-btn-primary">Connect AWS</Link>
            )}
          </div>
        </div>

        {data?.freeCooldownUntil && (
          <div className="sq-alert sq-alert-warn">
            <Clock size={16} />
            <span>
              Free plan scan quota reached (1/1 this month). Next manual scan unlocks on{' '}
              <strong>{new Date(data.freeCooldownUntil).toLocaleDateString()}</strong>. Upgrade to Seed for daily scans.
            </span>
          </div>
        )}

        {error && (
          <div className="sq-alert sq-alert-error">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        {/* Score Overview */}
        <section className="sq-score-grid">
          <div className="sq-card sq-score-card">
            <span className="sq-label">Securiq Score</span>
            <div className="sq-score-value">
              {data?.securiqScore !== null && data?.securiqScore !== undefined
                ? `${data.securiqScore}`
                : '—'}
              <span className="sq-score-denom">/100</span>
            </div>
            <span className="sq-muted sq-small">
              <Clock size={13} />{' '}
              {data?.lastScannedAt
                ? `Last scanned ${new Date(data.lastScannedAt).toLocaleString()}`
                : 'Not scanned yet'}
            </span>
          </div>

          <div className="sq-card">
            <span className="sq-label">Critical Blockers</span>
            <div className="sq-metric sq-metric-red">{data?.criticalBlockers.length ?? 0}</div>
          </div>

          <div className="sq-card">
            <span className="sq-label">Compliance Gaps</span>
            <div className="sq-metric sq-metric-amber">{data?.complianceGaps.length ?? 0}</div>
          </div>

          <div className="sq-card">
            <span className="sq-label">Passing Controls</span>
            <div className="sq-metric sq-metric-green">{data?.passingControls.length ?? 0}</div>
          </div>
        </section>

        {data && data.lockedCount > 0 && (
          <div className="sq-alert sq-alert-warn">
            <Lock size={16} />
            <span>
              Free plan unlocks your top 3 failing findings. Upgrade to Seed ($149/mo) to unlock {data.lockedCount} additional finding(s) and full Terraform/CLI remediation.
            </span>
          </div>
        )}

        {/* Grouped Buckets */}
        <section className="sq-card">
          <h2>Critical Blockers</h2>
          <FindingsTable
            items={data?.criticalBlockers || []}
            emptyText="No Critical Blockers detected."
            onSelectFinding={(item) => setSelectedFinding(item)}
          />
        </section>

        <section className="sq-card">
          <h2>Compliance Gaps</h2>
          <FindingsTable
            items={data?.complianceGaps || []}
            emptyText="No High/Medium compliance gaps detected."
            onSelectFinding={(item) => setSelectedFinding(item)}
          />
        </section>

        <section className="sq-card">
          <h2>Passing Controls</h2>
          <FindingsTable
            items={data?.passingControls || []}
            emptyText="Run a scan to inspect passing controls."
            onSelectFinding={(item) => setSelectedFinding(item)}
          />
        </section>

        {/* Scan History */}
        <section className="sq-card">
          <h2>Scan History</h2>
          {history.length === 0 ? (
            <p className="sq-muted">No scans recorded yet.</p>
          ) : (
            <div className="sq-table-wrap">
              <table className="sq-table">
                <thead>
                  <tr>
                    <th>Started</th>
                    <th>Trigger</th>
                    <th>Status</th>
                    <th>Securiq Score</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((s) => (
                    <tr key={s.id}>
                      <td>{new Date(s.started_at).toLocaleString()}</td>
                      <td>{s.trigger_type}</td>
                      <td>{s.status}</td>
                      <td className="sq-mono">{s.securiq_score ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </main>

      <FixDrawer
        finding={selectedFinding}
        accessToken={accessToken}
        orgId={activeOrg?.id || null}
        onClose={() => setSelectedFinding(null)}
        onVerified={loadDashboard}
      />
    </div>
  );
}
