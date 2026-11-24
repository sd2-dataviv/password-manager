import { useState, type FormEvent } from 'react';
import { MIN_MASTER_PASSWORD_LENGTH, registerAccount, unlockAccount, type UnlockedSession } from '../lib/session';
import { Icon } from './Icon';
import { PasswordField } from './PasswordField';
import { StrengthMeter } from './StrengthMeter';

type Mode = 'login' | 'register';

interface AuthScreenProps {
  initialEmail: string;
  notice: string | null;
  onUnlock: (session: UnlockedSession) => void;
}

export function AuthScreen({ initialEmail, notice, onUnlock }: AuthScreenProps) {
  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isRegister = mode === 'register';

  const switchMode = (next: Mode) => {
    setMode(next);
    setError(null);
    setPassword('');
    setConfirm('');
  };

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (isRegister) {
      if (password.length < MIN_MASTER_PASSWORD_LENGTH) {
        return setError(`Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
      }
      if (password !== confirm) return setError('Master passwords do not match.');
      if (!acknowledged) return setError('Please confirm you understand the master password cannot be recovered.');
    }
    setBusy(true);
    try {
      const session = isRegister ? await registerAccount(email, password) : await unlockAccount(email, password);
      setPassword('');
      setConfirm('');
      onUnlock(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Something went wrong.');
      setBusy(false);
    }
  }

  return (
    <main className="auth">
      <div className="auth-card">
        <div className="brand brand-lg">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <span>Vault</span>
        </div>
        <p className="auth-tagline">End-to-end encrypted password manager</p>

        <div className="segmented" role="tablist" aria-label="Account">
          <button
            type="button"
            role="tab"
            aria-selected={!isRegister}
            className={!isRegister ? 'active' : ''}
            onClick={() => switchMode('login')}
          >
            Unlock
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={isRegister}
            className={isRegister ? 'active' : ''}
            onClick={() => switchMode('register')}
          >
            Create account
          </button>
        </div>

        {notice && !error && (
          <p className="notice">
            <Icon name="lock" /> {notice}
          </p>
        )}

        <form onSubmit={onSubmit} className="form">
          <div className="field">
            <label htmlFor="auth-email">Email</label>
            <input
              id="auth-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="username"
              required
              autoFocus={!initialEmail}
            />
          </div>

          <div className="field">
            <label htmlFor="auth-password">Master password</label>
            <PasswordField
              id="auth-password"
              value={password}
              onChange={setPassword}
              autoComplete={isRegister ? 'new-password' : 'current-password'}
              required
              autoFocus={Boolean(initialEmail)}
            />
            {isRegister && <StrengthMeter password={password} />}
          </div>

          {isRegister && (
            <>
              <div className="field">
                <label htmlFor="auth-confirm">Confirm master password</label>
                <PasswordField
                  id="auth-confirm"
                  value={confirm}
                  onChange={setConfirm}
                  autoComplete="new-password"
                  required
                />
              </div>
              <label className="checkbox">
                <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                <span>
                  I understand my master password <strong>cannot be recovered</strong>. If I forget it, my vault is
                  lost.
                </span>
              </label>
            </>
          )}

          {error && (
            <p className="form-error" role="alert">
              {error}
            </p>
          )}

          <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
            {busy ? (isRegister ? 'Creating encrypted vault…' : 'Deriving keys…') : isRegister ? 'Create vault' : 'Unlock'}
          </button>
        </form>

        <p className="auth-footnote">
          Your master password never leaves this device. Credentials are encrypted in your browser with AES-256-GCM
          before they're sent to the server.
        </p>
      </div>
    </main>
  );
}
