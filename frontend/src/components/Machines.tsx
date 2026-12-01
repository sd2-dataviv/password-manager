import { useCallback, useEffect, useState } from 'react';
import type { HostInfo, VaultApi } from '../lib/api';
import { checkHostTrust, createSigningKey, loadSigningKey, type AdminSigningKey, type HostTrust } from '../lib/fleet';
import { formatRelative } from '../lib/format';
import { AddMachineDialog } from './AddMachineDialog';
import { BulkUserDialog } from './BulkUserDialog';
import { Icon } from './Icon';
import { MachinePage } from './MachinePage';
import { useToast } from './Toast';
import type { SavePassword } from './UserDialog';

const REFRESH_MS = 15_000;

type KeyState =
  | { status: 'loading' }
  | { status: 'none' }
  | { status: 'ready'; key: AdminSigningKey }
  | { status: 'error'; message: string };

interface MachinesProps {
  api: VaultApi;
  vaultKey: CryptoKey;
  onError: (err: unknown) => void;
  /** Saves a machine user's password in the vault (shared with the Logins list). */
  onSavePassword: SavePassword;
}

export function Machines({ api, vaultKey, onError, onSavePassword }: MachinesProps) {
  const notify = useToast();
  const [keyState, setKeyState] = useState<KeyState>({ status: 'loading' });
  const [creating, setCreating] = useState(false);
  const [hosts, setHosts] = useState<HostInfo[] | null>(null);
  const [trust, setTrust] = useState<Map<string, HostTrust>>(new Map());
  const [adding, setAdding] = useState(false);
  const [bulk, setBulk] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    loadSigningKey(api, vaultKey).then(
      (key) => !cancelled && setKeyState(key ? { status: 'ready', key } : { status: 'none' }),
      (err: unknown) =>
        !cancelled &&
        setKeyState({ status: 'error', message: err instanceof Error ? err.message : 'Could not load your key.' }),
    );
    return () => {
      cancelled = true;
    };
  }, [api, vaultKey]);

  const ready = keyState.status === 'ready';

  const refresh = useCallback(() => {
    api.listHosts().then(setHosts, onError);
  }, [api, onError]);

  useEffect(() => {
    if (!ready) return;
    refresh();
    const timer = window.setInterval(refresh, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [ready, refresh]);

  // Check each machine's signed key here rather than trusting the server's word for it.
  const signingKey = keyState.status === 'ready' ? keyState.key : null;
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

  async function setUp() {
    setCreating(true);
    try {
      setKeyState({ status: 'ready', key: await createSigningKey(api, vaultKey) });
    } catch (err) {
      onError(err);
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
  if (keyState.status === 'none') {
    return (
      <div className="empty">
        <span className="empty-icon">
          <Icon name="server" />
        </span>
        <h2>Manage your Ubuntu machines</h2>
        <p>
          Create, lock and remove local users, and control their passwords and access, from here. A small agent on each
          machine applies the changes.
        </p>
        <p>
          First, create your signing key. It's stored encrypted in your vault, and machines only accept changes signed
          with it, so not even the server can change them.
        </p>
        <button type="button" className="btn btn-primary" onClick={setUp} disabled={creating}>
          <Icon name="key" /> {creating ? 'Creating…' : 'Create signing key'}
        </button>
      </div>
    );
  }

  const key = keyState.key;
  const open = hosts?.find((h) => h.id === openId) ?? null;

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
          Your signing key: <span className="mono">{key.fingerprint}</span>
        </p>
        <div className="actions">
          {hosts && hosts.length > 1 && (
            <button type="button" className="btn btn-ghost" onClick={() => setBulk(true)}>
              <Icon name="plus" /> Add user to machines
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
          <p>Add an Ubuntu 22.04 or 24.04 machine to manage its local users from here.</p>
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
      {bulk && hosts && (
        <BulkUserDialog
          api={api}
          hosts={hosts}
          trust={trust}
          signingKey={key}
          onSavePassword={onSavePassword}
          onDone={refresh}
          onClose={() => setBulk(false)}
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
