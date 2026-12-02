import { useCallback, useEffect, useState, type FormEvent } from 'react';
import type { HostInfo, SigningKeyRecord, VaultApi } from '../lib/api';
import {
  checkHostTrust,
  createSigningKey,
  fetchSigningKey,
  needsPassphrase,
  openSigningKey,
  passphraseProtection,
  unlockWithPassphrase,
  windowsOutOfSupport,
  type AdminSigningKey,
  type HostTrust,
} from '../lib/fleet';
import { formatRelative } from '../lib/format';
import { MIN_MASTER_PASSWORD_LENGTH } from '../lib/session';
import { AddMachineDialog } from './AddMachineDialog';
import { BulkUserDialog } from './BulkUserDialog';
import { WindowsBulkDialog } from './WindowsBulkDialog';
import { Icon } from './Icon';
import { MachinePage } from './MachinePage';
import { PasswordField } from './PasswordField';
import { StrengthMeter } from './StrengthMeter';
import { useToast } from './Toast';
import type { SavePassword } from './UserDialog';
import { WindowsMachinePage } from './WindowsMachinePage';

const REFRESH_MS = 15_000;

type KeyState =
  | { status: 'loading' }
  | { status: 'none' }
  /** Platform mode: the shared key is protected by the admins' passphrase. */
  | { status: 'locked'; record: SigningKeyRecord }
  | { status: 'ready'; key: AdminSigningKey }
  | { status: 'error'; message: string };

interface MachinesProps {
  api: VaultApi;
  vaultKey: CryptoKey;
  /**
   * Platform mode: the server holds every vault key, so the signing key is protected by a
   * passphrase that only admins know (and that never leaves the browser) instead.
   */
  passphrase: boolean;
  /** The key unlocked earlier in this session, so the passphrase isn't asked for again. */
  unlockedKey: AdminSigningKey | null;
  onUnlocked: (key: AdminSigningKey) => void;
  onError: (err: unknown) => void;
  /** Saves a machine user's password in the vault (shared with the Logins list). */
  onSavePassword: SavePassword;
}

export function Machines({
  api,
  vaultKey,
  passphrase,
  unlockedKey,
  onUnlocked,
  onError,
  onSavePassword,
}: MachinesProps) {
  const notify = useToast();
  const [keyState, setKeyState] = useState<KeyState>(() =>
    unlockedKey ? { status: 'ready', key: unlockedKey } : { status: 'loading' },
  );
  const [creating, setCreating] = useState(false);
  const [hosts, setHosts] = useState<HostInfo[] | null>(null);
  const [trust, setTrust] = useState<Map<string, HostTrust>>(new Map());
  const [adding, setAdding] = useState(false);
  const [bulk, setBulk] = useState<'ubuntu' | 'windows' | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);

  useEffect(() => {
    if (unlockedKey) return;
    let cancelled = false;
    (async (): Promise<KeyState> => {
      const record = await fetchSigningKey(api);
      if (!record) return { status: 'none' };
      if (passphrase) {
        if (needsPassphrase(record)) return { status: 'locked', record };
        return { status: 'error', message: 'The signing key is not protected by a passphrase. Check the server.' };
      }
      return { status: 'ready', key: await openSigningKey(record, vaultKey) };
    })().then(
      (state) => !cancelled && setKeyState(state),
      (err: unknown) =>
        !cancelled &&
        setKeyState({ status: 'error', message: err instanceof Error ? err.message : 'Could not load your key.' }),
    );
    return () => {
      cancelled = true;
    };
  }, [api, vaultKey, passphrase, unlockedKey]);

  const signingKey = keyState.status === 'ready' ? keyState.key : null;
  useEffect(() => {
    if (signingKey) onUnlocked(signingKey);
  }, [signingKey, onUnlocked]);

  const refresh = useCallback(() => {
    api.listHosts().then(setHosts, onError);
  }, [api, onError]);

  useEffect(() => {
    if (!signingKey) return;
    refresh();
    const timer = window.setInterval(refresh, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [signingKey, refresh]);

  // Check each machine's signed key here rather than trusting the server's word for it.
  useEffect(() => {
    if (!signingKey || !hosts) return;
    let cancelled = false;
    Promise.all(hosts.map(async (h) => [h.id, await checkHostTrust(h, signingKey)] as const)).then((entries) => {
      if (!cancelled) setTrust(new Map(entries));
    });
    return () => {
      cancelled = true;
    };
  }, [hosts, signingKey]);

  async function setUp(newPassphrase?: string) {
    setCreating(true);
    try {
      const protection = newPassphrase ? await passphraseProtection(newPassphrase) : vaultKey;
      setKeyState({ status: 'ready', key: await createSigningKey(api, protection) });
    } catch (err) {
      onError(err);
      // Someone else may have set it up in the meantime: show the unlock form for theirs.
      const record = await fetchSigningKey(api).catch(() => null);
      if (record && needsPassphrase(record)) setKeyState({ status: 'locked', record });
    } finally {
      setCreating(false);
    }
  }

  if (keyState.status === 'loading') return <div className="empty">Loading…</div>;
  if (keyState.status === 'error') {
    return (
      <p className="form-error" role="alert">
        {keyState.message}
      </p>
    );
  }
  if (keyState.status === 'locked') {
    return <UnlockSigningKey record={keyState.record} onUnlocked={(key) => setKeyState({ status: 'ready', key })} />;
  }
  if (keyState.status === 'none') {
    return (
      <div className="empty">
        <span className="empty-icon">
          <Icon name="server" />
        </span>
        <h2>Manage your Ubuntu and Windows machines</h2>
        <p>
          Create, lock and remove local users, and control their passwords and access, from here. A small agent on each
          machine applies the changes.
        </p>
        {passphrase ? (
          <CreatePassphrase busy={creating} onCreate={(p) => setUp(p)} />
        ) : (
          <>
            <p>
              First, create your signing key. It's stored encrypted in your vault, and machines only accept changes
              signed with it, so not even the server can change them.
            </p>
            <button type="button" className="btn btn-primary" onClick={() => setUp()} disabled={creating}>
              <Icon name="key" /> {creating ? 'Creating…' : 'Create signing key'}
            </button>
          </>
        )}
      </div>
    );
  }

  const key = keyState.key;
  // A bulk action targets machines of one operating system (W-17).
  const ubuntuHosts = hosts?.filter((h) => h.platform !== 'windows') ?? [];
  const windowsHosts = hosts?.filter((h) => h.platform === 'windows') ?? [];
  const open = hosts?.find((h) => h.id === openId) ?? null;

  if (open?.platform === 'windows') {
    return (
      <WindowsMachinePage
        api={api}
        host={open}
        trust={trust.get(open.id)}
        signingKey={key}
        onBack={() => setOpenId(null)}
        onChanged={refresh}
        onRemoved={(h) => {
          setOpenId(null);
          setHosts((prev) => prev?.filter((x) => x.id !== h.id) ?? null);
          notify(`“${h.name}” removed.`);
        }}
        onSavePassword={onSavePassword}
      />
    );
  }

  if (open) {
    return (
      <MachinePage
        api={api}
        host={open}
        trust={trust.get(open.id)}
        signingKey={key}
        onBack={() => setOpenId(null)}
        onChanged={refresh}
        onRemoved={(h) => {
          setOpenId(null);
          setHosts((prev) => prev?.filter((x) => x.id !== h.id) ?? null);
          notify(`“${h.name}” removed.`);
        }}
        onSavePassword={onSavePassword}
      />
    );
  }

  return (
    <>
      <div className="toolbar">
        <p className="meta" title="Machines pin this key when they enroll">
          {passphrase ? 'Admins’ signing key' : 'Your signing key'}: <span className="mono">{key.fingerprint}</span>
        </p>
        <div className="actions">
          {ubuntuHosts.length > 1 && (
            <button type="button" className="btn btn-ghost" onClick={() => setBulk('ubuntu')}>
              <Icon name="plus" /> {windowsHosts.length ? 'Add user to Ubuntu machines' : 'Add user to machines'}
            </button>
          )}
          {windowsHosts.length > 1 && (
            <button type="button" className="btn btn-ghost" onClick={() => setBulk('windows')}>
              <Icon name="plus" /> Add account to Windows machines
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
            <Icon name="plus" /> Add machine
          </button>
        </div>
      </div>

      {hosts === null ? (
        <div className="empty">Loading machines…</div>
      ) : hosts.length === 0 ? (
        <div className="empty">
          <span className="empty-icon">
            <Icon name="server" />
          </span>
          <h2>No machines yet</h2>
          <p>
            Add an Ubuntu 22.04 or 24.04 machine, or a Windows 10 or 11 machine, to manage its local users from here.
          </p>
          <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
            <Icon name="plus" /> Add machine
          </button>
        </div>
      ) : (
        <ul className="entry-list">
          {hosts.map((h) => (
            <MachineRow key={h.id} host={h} trust={trust.get(h.id)} onOpen={() => setOpenId(h.id)} />
          ))}
        </ul>
      )}

      {adding && <AddMachineDialog api={api} signingKey={key} onClose={() => setAdding(false)} onChanged={refresh} />}
      {bulk === 'ubuntu' && hosts && (
        <BulkUserDialog
          api={api}
          hosts={ubuntuHosts}
          trust={trust}
          signingKey={key}
          onSavePassword={onSavePassword}
          onDone={refresh}
          onClose={() => setBulk(null)}
        />
      )}
      {bulk === 'windows' && hosts && (
        <WindowsBulkDialog
          api={api}
          hosts={windowsHosts}
          trust={trust}
          signingKey={key}
          onSavePassword={onSavePassword}
          onDone={refresh}
          onClose={() => setBulk(null)}
        />
      )}
    </>
  );
}

function MachineRow({ host, trust, onOpen }: { host: HostInfo; trust: HostTrust | undefined; onOpen: () => void }) {
  const users = host.user_count === null ? null : `${host.user_count} user${host.user_count === 1 ? '' : 's'}`;
  const subtitle = [host.hostname, `${host.os_name} ${host.os_version}`, users].filter(Boolean).join(' · ');
  return (
    <li
      className="entry"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter' && e.target === e.currentTarget) onOpen();
      }}
    >
      <span className={`avatar machine-avatar${host.online ? ' online' : ''}`} aria-hidden="true">
        <Icon name="server" />
      </span>
      <div className="entry-main">
        <div className="entry-title">
          <span className="truncate">{host.name}</span>
        </div>
        <div className="entry-sub truncate">{subtitle}</div>
      </div>
      <div className="entry-badges machine-badges">
        {trust?.state === 'pending' && <span className="badge badge-warn">Needs confirmation</span>}
        {trust?.state === 'tampered' && <span className="badge badge-danger">Key changed</span>}
        {windowsOutOfSupport(host) && (
          <span className="badge badge-warn" title="Windows 10 no longer gets security updates">
            Out of support
          </span>
        )}
        {host.applied_generation < host.desired_generation ? (
          <span className="badge badge-muted" title="Changes are waiting to be applied">
            Pending
          </span>
        ) : host.sync === 'drift' ? (
          <span className="badge badge-warn" title="Users or groups were changed on the machine by hand">
            Changed on machine
          </span>
        ) : host.sync === 'failed' ? (
          <span className="badge badge-danger" title="Some changes could not be applied">
            Failed
          </span>
        ) : host.sync === 'refused' ? (
          <span className="badge badge-danger" title="The machine refused the latest changes">
            Refused
          </span>
        ) : null}
        {host.online ? (
          <span className="badge badge-ok">Online</span>
        ) : (
          <span className="badge badge-muted" title={`Last check-in ${formatRelative(host.last_seen_at)}`}>
            Offline
          </span>
        )}
      </div>
    </li>
  );
}

/** Platform mode, first admin: choose the passphrase that protects the shared signing key. */
function CreatePassphrase({ busy, onCreate }: { busy: boolean; onCreate: (passphrase: string) => void }) {
  const [first, setFirst] = useState('');
  const [second, setSecond] = useState('');
  const [error, setError] = useState<string | null>(null);

  function submit(e: FormEvent) {
    e.preventDefault();
    if ([...first].length < MIN_MASTER_PASSWORD_LENGTH) {
      return setError(`Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
    }
    if (first !== second) return setError('The two passphrases don’t match.');
    setError(null);
    onCreate(first);
  }

  return (
    <form className="form passphrase-form" onSubmit={submit}>
      <p>
        First, choose a <strong>signing passphrase</strong>. Machines only accept changes signed with a key that this
        passphrase protects. It never leaves your browser, so not even the server can change your machines. Every admin
        who manages machines needs it.
      </p>
      <div className="field">
        <label htmlFor="signing-passphrase">Signing passphrase</label>
        <PasswordField id="signing-passphrase" value={first} onChange={setFirst} autoComplete="new-password" />
        <StrengthMeter password={first} />
      </div>
      <div className="field">
        <label htmlFor="signing-passphrase-2">Type it again</label>
        <PasswordField id="signing-passphrase-2" value={second} onChange={setSecond} autoComplete="new-password" />
      </div>
      <p className="meta">
        It can’t be recovered or changed. If it’s lost, every machine has to be added again. Keep it in a safe place.
      </p>
      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}
      <button type="submit" className="btn btn-primary" disabled={busy}>
        <Icon name="key" /> {busy ? 'Creating…' : 'Create signing key'}
      </button>
    </form>
  );
}

/** Platform mode: unlock the shared signing key for this session. */
function UnlockSigningKey({
  record,
  onUnlocked,
}: {
  record: SigningKeyRecord;
  onUnlocked: (key: AdminSigningKey) => void;
}) {
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onUnlocked(await unlockWithPassphrase(record, value));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not unlock the signing key.');
      setBusy(false);
    }
  }

  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name="lock" />
      </span>
      <h2>Unlock machine management</h2>
      <form className="form passphrase-form" onSubmit={submit}>
        <p>Enter the admins’ signing passphrase. It stays in this browser and is forgotten when you close the page.</p>
        <p className="meta">
          Signing key <span className="mono">{record.fingerprint}</span>
        </p>
        <div className="field">
          <label htmlFor="unlock-passphrase">Signing passphrase</label>
          <PasswordField
            id="unlock-passphrase"
            value={value}
            onChange={setValue}
            autoComplete="current-password"
            autoFocus
          />
        </div>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn btn-primary" disabled={busy || !value}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </button>
      </form>
    </div>
  );
}
