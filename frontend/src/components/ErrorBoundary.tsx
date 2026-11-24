import { Component, type ErrorInfo, type ReactNode } from 'react';

interface State {
  failed: boolean;
}

/** Last-resort fallback. Drops all in-memory state (including keys) by asking the user to reload. */
export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Never log vault contents; the message and component stack are enough to debug.
    console.error('Unexpected UI error:', error.message, info.componentStack);
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <main className="auth">
        <div className="auth-card">
          <h1 className="fatal-title">Something went wrong</h1>
          <p className="fatal-text">
            The app hit an unexpected error. Your vault has been locked. Nothing was lost, because your data is
            stored encrypted on the server.
          </p>
          <button type="button" className="btn btn-primary btn-block" onClick={() => window.location.reload()}>
            Reload
          </button>
        </div>
      </main>
    );
  }
}

/** Web Crypto and the async clipboard only work in secure contexts (HTTPS or localhost). */
export function InsecureContextNotice() {
  return (
    <main className="auth">
      <div className="auth-card">
        <h1 className="fatal-title">Secure connection required</h1>
        <p className="fatal-text">
          This password manager encrypts your data in the browser, which requires HTTPS. Open it via an{' '}
          <code>https://</code> address (or <code>localhost</code> during development).
        </p>
      </div>
    </main>
  );
}
