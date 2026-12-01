import { useState, type ReactNode } from 'react';
import { Icon } from './Icon';

interface PasswordFieldProps {
  id: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete: string;
  required?: boolean;
  placeholder?: string;
  autoFocus?: boolean;
  /** Controlled visibility; falls back to internal state when omitted. */
  revealed?: boolean;
  onRevealedChange?: (revealed: boolean) => void;
  /** Extra buttons rendered inside the field, after the show/hide toggle. */
  actions?: ReactNode;
  readOnly?: boolean;
}

export function PasswordField({
  id,
  value,
  onChange,
  autoComplete,
  required,
  placeholder,
  autoFocus,
  revealed,
  onRevealedChange,
  actions,
  readOnly,
}: PasswordFieldProps) {
  const [internalRevealed, setInternalRevealed] = useState(false);
  const isRevealed = revealed ?? internalRevealed;
  const toggle = () => (onRevealedChange ? onRevealedChange(!isRevealed) : setInternalRevealed(!isRevealed));

  return (
    <div className="input-group">
      <input
        id={id}
        type={isRevealed ? 'text' : 'password'}
        value={value}
        readOnly={readOnly}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        required={required}
        placeholder={placeholder}
        autoFocus={autoFocus}
        spellCheck={false}
        autoCapitalize="off"
        className="mono"
      />
      <button
        type="button"
        className="icon-btn"
        onClick={toggle}
        aria-pressed={isRevealed}
        aria-label={isRevealed ? 'Hide password' : 'Show password'}
        title={isRevealed ? 'Hide' : 'Show'}
      >
        <Icon name={isRevealed ? 'eyeOff' : 'eye'} />
      </button>
      {actions}
    </div>
  );
}
