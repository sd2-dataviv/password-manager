import { useCallback, useEffect, useRef, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { ToastProvider } from './components/Toast';
import { Vault } from './components/Vault';
import { createVaultApi, type Account } from './lib/api';
import { clearCopiedSecret } from './lib/clipboard';
import type { UnlockedSession } from './lib/session';

export default function App() {
  const [session, setSession] = useState<UnlockedSession | null>(null);
  const [lockNotice, setLockNotice] = useState<string | null>(null);
  const [lastEmail, setLastEmail] = useState('');
  const sessionRef = useRef<UnlockedSession | null>(null);

  useEffect(() => {
    sessionRef.current = session;
  }, [session]);

  /** Drop all key material from memory and return to the unlock screen. */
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

  return (
    <ToastProvider>
      {session ? (
        <Vault session={session} onLock={lock} onAccountChange={updateAccount} />
      ) : (
        <AuthScreen
          key={lastEmail}
          initialEmail={lastEmail}
          notice={lockNotice}
          onUnlock={(s) => {
            setLockNotice(null);
            setSession(s);
          }}
        />
      )}
    </ToastProvider>
  );
}
