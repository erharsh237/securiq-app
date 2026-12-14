export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export default function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  return (
    <span className={`sq-sev-badge sq-sev-${severity.toLowerCase()}`}>
      {severity}
    </span>
  );
}
