import { estimateStrength } from '../lib/passwordTools';

export function StrengthMeter({ password }: { password: string }) {
  const { score, label } = estimateStrength(password);
  const empty = password.length === 0;
  return (
    <div className="strength" data-score={empty ? undefined : score} aria-live="polite">
      <div className="strength-track">
        <div className="strength-bar" style={{ width: empty ? '0%' : `${(score + 1) * 20}%` }} />
      </div>
      <span className="strength-label">{empty ? '' : label}</span>
    </div>
  );
}
