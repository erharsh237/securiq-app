import FixButton from './FixButton';
import SeverityBadge, { type SeverityLevel } from './SeverityBadge';

export interface FindingItem {
  id: string;
  awsAccountId: string;
  ruleId: string;
  service: string;
  title: string;
  severity: SeverityLevel;
  soc2: string[];
  cis: string;
  resourceArn: string;
  region: string;
  status: 'FAIL' | 'PASS' | 'SUPPRESSED';
  locked?: boolean;
}

export default function FindingsTable({
  items,
  emptyText,
  onSelectFinding,
}: {
  items: FindingItem[];
  emptyText: string;
  onSelectFinding: (item: FindingItem) => void;
}) {
  if (items.length === 0) {
    return <p className="sq-empty-bucket">{emptyText}</p>;
  }

  return (
    <div className="sq-table-wrap">
      <table className="sq-table">
        <thead>
          <tr>
            <th>Rule</th>
            <th>Severity</th>
            <th>Finding</th>
            <th>Resource</th>
            <th>Region</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id} className={item.locked ? 'sq-row-locked' : ''}>
              <td className="sq-mono">{item.ruleId}</td>
              <td>
                <SeverityBadge severity={item.severity} />
              </td>
              <td>
                <div className="sq-finding-title">{item.title}</div>
                <div className="sq-finding-meta">
                  SOC 2 {item.soc2.join(', ')} · {item.cis}
                </div>
              </td>
              <td className="sq-mono sq-arn-cell">{item.resourceArn}</td>
              <td>{item.region}</td>
              <td>
                <FixButton
                  locked={item.locked}
                  onClick={() => onSelectFinding(item)}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
