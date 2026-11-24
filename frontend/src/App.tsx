import { useCallback, useEffect, useRef, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { PlatformScreen } from './components/PlatformScreen';
import { ToastProvider } from './components/Toast';
import { Vault } from './components/Vault';
import { authApi, createVaultApi, type Account } from './lib/api';
import { clearCopiedSecret } from './lib/clipboard';
import { platformSignIn, type UnlockedSession } from './lib/session';

/** "password": email + master password. "platform": WorkflowHub signs the user in, no form. */
type Mode = 'detecting' | 'password' | 'platform';

export default function App() {
  const [mode, setMode] = useState<Mode>('detecting');
  const [modeError, setModeError] = useState<string | null>(null);
  const [session, setSession] = useState<UnlockedSession | null>(null);
  const [lockNotice, setLockNotice] = useState<string | null>(null);
  const [lastEmail, setLastEmail] = useState('');
  const [platformError, setPlatformError] = useState<string | null>(null);
  const sessionRef = useRef<UnlockedSession | null>(null);
  const signingIn = useRef(false);

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  const detectMode = useCallback(() => {
    setModeError(null);
    authApi.platformMode().then(
      (platform) => setMode(platform ? 'platform' : 'password'),
      (err: unknown) => setModeError(err instanceof Error ? err.message : 'Cannot reach the server.'),
    );
  }, []);

  useEffect(detectMode, [detectMode]);

  const signInWithPlatform = useCallback(() => {
    if (signingIn.current) return;
    signingIn.current = true;
    setPlatformError(null);
    platformSignIn()
      .then(setSession, (err: unknown) => setPlatformError(err instanceof Error ? err.message : 'Sign-in failed.'))
      .finally(() => {
        signingIn.current = false;
      });
  }, []);

  // Platform mode has nothing to unlock: whenever there's no session, sign in again silently.
  useEffect(() => {
    if (mode === 'platform' && !session) signInWithPlatform();
  }, [mode, session, signInWithPlatform]);

  /** Drop all key material from memory and return to the unlock screen (or re-sign-in, in platform mode). */
  const lock = useCallback((message?: string, { remote = true }: { remote?: boolean } = {}) => {
    const current = sessionRef.current;
    if (!current) return;
    sessionRef.current = null;
    if (remote) createVaultApi(current.token, () => {}).logout().catch(() => {});
    clearCopiedSecret();
    setLastEmail(current.account.email);
    setLockNotice(message ?? null);
    setSession(null);
  }, []);

  const updateAccount = useCallback(
    (account: Account) => setSession((s) => (s ? { ...s, account } : s)),
    [],
  );

  let screen;
  if (session) {
    screen = <Vault session={session} onLock={lock} onAccountChange={updateAccount} />;
  } else if (mode === 'password') {
    screen = (
      <AuthScreen
        key={lastEmail}
        initialEmail={lastEmail}
        notice={lockNotice}
        onUnlock={(s) => {
          setLockNotice(null);
          setSession(s);
        }}
      />
    );
  } else {
    const error = modeError ?? (mode === 'platform' ? platformError : null);
    screen = <PlatformScreen error={error} onRetry={modeError ? detectMode : signInWithPlatform} />;
  }

  return <ToastProvider>{screen}</ToastProvider>;
}
