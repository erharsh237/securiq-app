import { Wrench, Lock } from 'lucide-react';

export default function FixButton({
  locked,
  onClick,
}: {
  locked?: boolean;
  onClick: () => void;
}) {
  if (locked) {
    return (
      <button type="button" className="sq-btn-locked" onClick={onClick}>
        <Lock size={14} />
        <span>Upgrade to Unlock</span>
      </button>
    );
  }

  return (
    <button type="button" className="sq-btn-secondary" onClick={onClick}>
      <Wrench size={14} />
      <span>View Fix</span>
    </button>
  );
}
