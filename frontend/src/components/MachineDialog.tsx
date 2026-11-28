import { useEffect, useState } from 'react';
import {
  ApiError,
  type AuditEvent,
  type HostDetail,
  type HostInfo,
  type InventoryUser,
  type VaultApi,
} from '../lib/api';
import type { AdminSigningKey, HostTrust } from '../lib/fleet';
import { formatDate, formatDateTime, formatRelative } from '../lib/format';
import { describeEvent } from './Activity';
import { ConfirmFingerprint } from './ConfirmFingerprint';
import { Modal } from './Modal';

interface MachineDialogProps {
  api: VaultApi;
  host: HostInfo;
  trust: HostTrust | undefined;
  signingKey: AdminSigningKey;
  onClose: () => void;
  onChanged: () => void;
  onRemoved: (host: HostInfo) => void;
}

export function MachineDialog({ api, host, trust, signingKey, onClose, onChanged, onRemoved }: MachineDialogProps) {
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.getHost(host.id), api.listAudit({ hostId: host.id, limit: 10 })]).then(
      ([d, e]) => {
        if (cancelled) return;
        setDetail(d);
        setEvents(e);
      },
      (err: unknown) => {
        if (!cancelled && !(err instanceof ApiError && err.status === 401)) {
          setLoadError(err instanceof Error ? err.message : 'Could not load this machine.');
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [api, host.id, host.trusted_at, host.last_seen_at]);

  async function remove() {
    setRemoving(true);
    setRemoveError(null);
    try {
      await api.removeHost(host.id);
      onRemoved(host);
    } catch (err) {
      setRemoveError(err instanceof Error ? err.message : 'Could not remove the machine.');
      setRemoving(false);
    }
  }

  const users = detail?.report?.inventory.users ?? [];

  return (
    <Modal title={host.name} onClose={onClose} wide>
      {trust?.state === 'tampered' && (
        <p className="form-error" role="alert">
          This machine's key no longer matches the one you confirmed. The server may have been tampered with. Don't make
          changes to it; remove it and enroll it again after checking the server.
        </p>
      )}

      {trust?.state === 'pending' && (
        <section className="settings-section">
          <h3>Confirm this machine</h3>
          <p className="meta spaced-below">
            The machine connected but isn't trusted yet. Enter the agent key fingerprint it printed when it enrolled.
          </p>
          <ConfirmFingerprint api={api} host={host} signingKey={signingKey} onTrusted={onChanged} />
        </section>
      )}

      <section className="settings-section">
        <h3>Machine</h3>
        <dl className="kv">
          <dt>Status</dt>
          <dd>
            {host.online ? 'Online' : 'Offline'} · last check-in {formatRelative(host.last_seen_at)}
            {host.last_seen_ip ? ` from ${host.last_seen_ip}` : ''}
          </dd>
          <dt>Hostname</dt>
          <dd>{host.hostname}</dd>
          <dt>System</dt>
          <dd>
            {host.os_name} {host.os_version} · agent {host.agent_version}
          </dd>
          <dt>Enrolled</dt>
          <dd>{formatDateTime(host.enrolled_at)}</dd>
          <dt>Agent key</dt>
          <dd className="mono">{trust?.fingerprint ?? '…'}</dd>
          {host.trusted_at && (
            <>
              <dt>Confirmed</dt>
              <dd>{formatDateTime(host.trusted_at)}</dd>
            </>
          )}
        </dl>
      </section>

      <section className="settings-section">
        <h3>Local users</h3>
        {loadError ? (
          <p className="form-error">{loadError}</p>
        ) : !detail ? (
          <p className="meta">Loading…</p>
        ) : !detail.report ? (
          <p className="meta">The agent hasn't reported yet. Start it with sudo systemctl enable --now pm-agent.</p>
        ) : (
          <>
            <UsersTable users={users} />
            <p className="meta spaced-above">
              Reported {formatRelative(detail.report.received_at)}. Read-only for now; managing users arrives in the
              next release.
            </p>
          </>
        )}
      </section>

      {events.length > 0 && (
        <section className="settings-section">
          <h3>Recent activity</h3>
          <ul className="activity-list compact">
            {events.map((e) => (
              <li key={e.id}>
                <span>{describeEvent(e)}</span>
                <time className="meta" dateTime={e.occurred_at} title={formatDateTime(e.occurred_at)}>
                  {formatRelative(e.occurred_at)}
                </time>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="settings-section">
        {confirmRemove ? (
          <div className="confirm-bar">
            <span>Remove “{host.name}”? Users already on it stay; it just stops receiving changes.</span>
            <div className="actions">
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirmRemove(false)}>
                Cancel
              </button>
              <button type="button" className="btn btn-danger btn-sm" onClick={remove} disabled={removing}>
                {removing ? 'Removing…' : 'Remove'}
              </button>
            </div>
          </div>
        ) : (
          <footer className="modal-footer">
            <button type="button" className="btn btn-danger-text" onClick={() => setConfirmRemove(true)}>
              Remove machine
            </button>
            <span className="spacer" />
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              Close
            </button>
          </footer>
        )}
        {removeError && (
          <p className="form-error spaced-above" role="alert">
            {removeError}
          </p>
        )}
      </section>
    </Modal>
  );
}

function userStatus(user: InventoryUser, today: string): { label: string; tone: string } {
  if (user.account_expires && user.account_expires <= today) return { label: 'Expired', tone: 'badge-danger' };
  if (user.locked && user.password_set) return { label: 'Locked', tone: 'badge-warn' };
  if (!user.password_set) return { label: 'No password', tone: 'badge-muted' };
  return { label: 'Active', tone: 'badge-ok' };
}

function UsersTable({ users }: { users: InventoryUser[] }) {
  if (users.length === 0) return <p className="meta">No local users with UID 1000–59999.</p>;
  const today = new Date().toISOString().slice(0, 10);
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Status</th>
            <th>Groups</th>
            <th>SSH keys</th>
            <th>Expires</th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => {
            const status = userStatus(u, today);
            const fullName = u.gecos.split(',')[0];
            const sudo = u.groups.includes('sudo') || u.groups.includes('admin');
            const others = u.groups.filter((g) => g !== u.name && g !== 'sudo' && g !== 'admin');
            return (
              <tr key={u.name}>
                <td>
                  <div className="user-cell">
                    <span className="mono">{u.name}</span>
                    {fullName && <span className="meta">{fullName}</span>}
                  </div>
                </td>
                <td>
                  <span className={`badge ${status.tone}`}>{status.label}</span>
                </td>
                <td>
                  {sudo && <span className="badge badge-accent">sudo</span>} {others.join(', ') || (sudo ? '' : '—')}
                </td>
                <td>{u.ssh_key_count === null ? <span title="Not readable safely">?</span> : u.ssh_key_count}</td>
                <td>{u.account_expires ? formatDate(u.account_expires) : 'Never'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
