import { useCallback, useEffect, useRef, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { PlatformScreen } from './components/PlatformScreen';
import { ToastProvider } from './components/Toast';
import { Vault } from './components/Vault';
import { authApi, createVaultApi, type Account } from './lib/api';
import { clearCopiedSecret } from './lib/clipboard';
import {
  NotInPlatformError,
  forgetPlatformSession,
  platformPasswordSignIn,
  platformSignIn,
  type UnlockedSession,
} from './lib/session';

/** "password": email + master password. "platform": WorkflowHub accounts, no master password. */
type Mode = 'detecting' | 'password' | 'platform';

export default function App() {
  const [mode, setMode] = useState<Mode>('detecting');
  // Platform mode: whether WorkflowHub's gate is in front of the app (then a token is always at hand).
  const [gate, setGate] = useState(true);
  const [modeError, setModeError] = useState<string | null>(null);
  const [session, setSession] = useState<UnlockedSession | null>(null);
  const [lockNotice, setLockNotice] = useState<string | null>(null);
  const [lastEmail, setLastEmail] = useState('');
  const [platformError, setPlatformError] = useState<string | null>(null);
  // Platform mode without a token or a session to resume: show the WorkflowHub sign-in form.
  const [needsForm, setNeedsForm] = useState(false);
  const sessionRef = useRef<UnlockedSession | null>(null);
  const signingIn = useRef(false);

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  const detectMode = useCallback(() => {
    setModeError(null);
    authApi.authMode().then(
      (found) => {
        setGate(found.gate);
        setMode(found.platform ? 'platform' : 'password');
      },
      (err: unknown) => setModeError(err instanceof Error ? err.message : 'Cannot reach the server.'),
    );
  }, []);

  useEffect(detectMode, [detectMode]);

  const signInWithPlatform = useCallback(() => {
    if (signingIn.current) return;
    signingIn.current = true;
    setPlatformError(null);
    platformSignIn()
      .then(setSession, (err: unknown) => {
        if (err instanceof NotInPlatformError) setNeedsForm(true);
        else setPlatformError(err instanceof Error ? err.message : 'Sign-in failed.');
      })
      .finally(() => {
        signingIn.current = false;
      });
  }, []);

  // Platform mode has nothing to unlock: whenever there's no session, sign in again silently if possible.
  useEffect(() => {
    if (mode === 'platform' && !session && !needsForm) signInWithPlatform();
  }, [mode, session, needsForm, signInWithPlatform]);

  /** Drop all key material from memory and return to the unlock screen (or re-sign-in, in platform mode). */
  const lock = useCallback((message?: string, { remote = true }: { remote?: boolean } = {}) => {
    const current = sessionRef.current;
    if (!current) return;
    sessionRef.current = null;
    if (remote) createVaultApi(current.token, () => {}).logout().catch(() => {});
    if (current.platform) forgetPlatformSession();
    clearCopiedSecret();
    setLastEmail(current.account.email);
    setLockNotice(message ?? null);
    setSession(null);
  }, []);

  const updateAccount = useCallback(
    (account: Account) => setSession((s) => (s ? { ...s, account } : s)),
    [],
  );

  const signInWithPassword = useCallback(async (email: string, password: string) => {
    const signedIn = await platformPasswordSignIn(email, password);
    setLockNotice(null);
    setNeedsForm(false);
    setSession(signedIn);
  }, []);

  let screen;
  if (session) {
    screen = (
      <Vault
        session={session}
        onLock={lock}
        onAccountChange={updateAccount}
        onSignOut={session.platform && !gate ? () => lock('You signed out.') : undefined}
      />
    );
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
    const form =
      mode === 'platform' && needsForm && !modeError
        ? { initialEmail: lastEmail, notice: lockNotice, onSignIn: signInWithPassword }
        : undefined;
    screen = (
      <PlatformScreen key={lastEmail} error={error} onRetry={modeError ? detectMode : signInWithPlatform} form={form} />
    );
  }

  return <ToastProvider>{screen}</ToastProvider>;
}
