import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { ErrorBoundary, InsecureContextNotice } from './components/ErrorBoundary';
import './styles.css';

const root = createRoot(document.getElementById('root')!);

if (!window.isSecureContext || !globalThis.crypto?.subtle) {
  root.render(<InsecureContextNotice />);
} else {
  // Loaded lazily: the crypto module reads crypto.subtle at import time.
  import('./App').then(({ default: App }) =>
    root.render(
      <StrictMode>
        <ErrorBoundary>
          <App />
        </ErrorBoundary>
      </StrictMode>,
    ),
  );
}
