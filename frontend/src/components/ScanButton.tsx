import { RefreshCw } from 'lucide-react';

export default function ScanButton({
  loading,
  disabled,
  onClick,
}: {
  loading: boolean;
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className="sq-btn-primary"
      disabled={loading || disabled}
      onClick={onClick}
    >
      <RefreshCw size={15} className={loading ? 'sq-spin' : ''} />
      <span>{loading ? 'Scanning AWS...' : 'Run Scan'}</span>
    </button>
  );
}
