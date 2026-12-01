import { useState, type FormEvent } from 'react';
import { Icon } from './Icon';
import { PasswordField } from './PasswordField';

/** Shown when there is no WorkflowHub token to sign in with (the app runs without the platform's gate). */
export interface PlatformForm {
  initialEmail: string;
  notice: string | null;
  onSignIn: (email: string, password: string) => Promise<void>;
}

interface PlatformScreenProps {
  /** null while signing in. */
  error: string | null;
  onRetry: () => void;
  /** Present when the user must sign in with their WorkflowHub email and password. */
  form?: PlatformForm;
}

/** Signing in through WorkflowHub: progress, a failure with retry, or the WorkflowHub sign-in form. */
export function PlatformScreen({ error, onRetry, form }: PlatformScreenProps) {
  return (
    <main className="auth">
      <div className="auth-card">
        <div className="brand brand-lg">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <span>Vault</span>
        </div>
        {form ? (
          <PlatformSignInForm {...form} />
        ) : error ? (
          <>
            <p className="form-error" role="alert">
              {error}
            </p>
            <button type="button" className="btn btn-primary btn-block" onClick={onRetry}>
              Try again
            </button>
          </>
        ) : (
          <p className="auth-tagline" role="status">
            Signing you in…
          </p>
        )}
      </div>
    </main>
  );
}

function PlatformSignInForm({ initialEmail, notice, onSignIn }: PlatformForm) {
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSignIn(email, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
      setBusy(false);
    }
  }

  return (
    <>
      <p className="auth-tagline">Sign in with your WorkflowHub account, or open this app from WorkflowHub.</p>
      {notice && !error && (
        <p className="notice">
          <Icon name="lock" /> {notice}
        </p>
      )}
      <form onSubmit={onSubmit} className="form">
        <div className="field">
          <label htmlFor="platform-email">WorkflowHub email</label>
          <input
            id="platform-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="username"
            required
            autoFocus={!initialEmail}
          />
        </div>
        <div className="field">
          <label htmlFor="platform-password">WorkflowHub password</label>
          <PasswordField
            id="platform-password"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            required
            autoFocus={Boolean(initialEmail)}
          />
        </div>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </>
  );
}
