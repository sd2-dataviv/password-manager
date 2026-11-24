import { Icon } from './Icon';

interface PlatformScreenProps {
  /** null while signing in. */
  error: string | null;
  onRetry: () => void;
}

/** Shown while connecting / signing in through WorkflowHub, or when that fails. No form. */
export function PlatformScreen({ error, onRetry }: PlatformScreenProps) {
  return (
    <main className="auth">
      <div className="auth-card">
        <div className="brand brand-lg">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <span>Vault</span>
        </div>
        {error ? (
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
