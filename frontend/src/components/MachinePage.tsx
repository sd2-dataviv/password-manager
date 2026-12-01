import { useCallback, useEffect, useState } from 'react';
import {
  ApiError,
  type AuditEvent,
  type DriftItem,
  type HostDetail,
  type HostInfo,
  type InventoryGroup,
  type InventoryUser,
  type VaultApi,
} from '../lib/api';
import { machineRef } from '../lib/assign';
import type { AdminSigningKey, HostTrust } from '../lib/fleet';
import { formatDate, formatDateTime, formatRelative } from '../lib/format';
import {
  acceptDrift,
  adoptProblem,
  agentHasDrift,
  agentIsOutdated,
  DRIFT_AGENT_VERSION,
  documentError,
  groupSyncState,
  loadDesiredState,
  MIN_AGENT_VERSION,
  nextState,
  publishState,
  reapplyUser,
  syncState,
  userFromMachine,
  type Change,
  type DesiredState,
  type DocGroup,
  type DocUser,
  type SyncState,
} from '../lib/hostState';
import { describeEvent } from './Activity';
import { useAssigner } from './AssignContext';
import { ConfirmFingerprint } from './ConfirmFingerprint';
import { DriftDialog } from './DriftDialog';
import { DeleteGroupDialog, GroupDialog } from './GroupDialog';
import { Icon } from './Icon';
import { useToast } from './Toast';
import { DeleteUserDialog, UserDialog, type SavePassword, type UserDialogMode } from './UserDialog';

const PENDING_REFRESH_MS = 4_000;

interface MachinePageProps {
  api: VaultApi;
  host: HostInfo;
  trust: HostTrust | undefined;
  signingKey: AdminSigningKey;
  onBack: () => void;
  onChanged: () => void;
  onRemoved: (host: HostInfo) => void;
  onSavePassword: SavePassword;
}

type Dialog =
  | UserDialogMode
  | { kind: 'delete'; user: DocUser }
  | { kind: 'createGroup' }
  | { kind: 'deleteGroup'; group: DocGroup }
  | { kind: 'drift'; target: 'user' | 'group'; name: string; items: DriftItem[] };

export function MachinePage({
  api,
  host,
  trust,
  signingKey,
  onBack,
  onChanged,
  onRemoved,
  onSavePassword,
}: MachinePageProps) {
  const notify = useToast();
  const assigner = useAssigner();
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [desired, setDesired] = useState<DesiredState | null>(null);
  const [stateError, setStateError] = useState<string | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [busyUser, setBusyUser] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [d, e] = await Promise.all([api.getHost(host.id), api.listAudit({ hostId: host.id, limit: 10 })]);
      setDetail(d);
      setEvents(e);
      setLoadError(null);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        setLoadError(err instanceof Error ? err.message : 'Could not load this machine.');
      }
      return;
    }
    try {
      setDesired(await loadDesiredState(api, host.id, signingKey));
      setStateError(null);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        setStateError(err instanceof Error ? err.message : 'Could not load the users of this machine.');
      }
    }
  }, [api, host.id, signingKey]);

  useEffect(() => {
    load();
  }, [load, host.trusted_at, host.last_seen_at]);

  // While the machine catches up, check more often so statuses update without a reload.
  const pending = Boolean(detail && desired && (detail.report?.applied_generation ?? 0) < desired.generation);
  useEffect(() => {
    if (!pending) return;
    const timer = window.setInterval(load, PENDING_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [pending, load]);

  const canManage = trust?.state === 'verified' && desired !== null && detail !== null && !stateError;

  async function publish(change: Change) {
    if (!desired || !detail) throw new Error('Still loading.');
    const next = nextState(desired, change, detail.report);
    try {
      await publishState(api, signingKey, next);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        await load();
        throw new Error('This machine was changed elsewhere in the meantime. It has been reloaded; please try again.');
      }
      throw err;
    }
    setDesired(next);
    onChanged();
    load();
  }

  async function setLocked(user: DocUser, locked: boolean) {
    setBusyUser(user.name);
    try {
      await publish({ kind: 'put', user: { ...user, locked } });
      notify(`${user.name} will be ${locked ? 'locked' : 'unlocked'} on ${host.name}.`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Could not save the change.', 'error');
    } finally {
      setBusyUser(null);
    }
  }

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

  const inventory = detail?.report?.inventory.users ?? [];
  const byName = new Map(inventory.map((u) => [u.name, u]));
  const managedNames = new Set([...(desired?.users ?? []), ...(desired?.deleted ?? [])].map((u) => u.name));
  const others = inventory.filter((u) => !u.managed && !managedNames.has(u.name));
  const deleting = (desired?.deleted ?? []).filter((d) => byName.get(d.name)?.managed);
  const refused = desired && detail ? documentError(desired, detail) : null;
  // Before 0.2 agents only report; 0.2 can't read the version 2 documents published since 0.3.
  const oldAgent = agentIsOutdated(host.agent_version);
  // Agents before 0.4 can't adopt users or report drift (they still apply everything else).
  const driftAgent = agentHasDrift(host.agent_version);
  const localGroups = new Map((detail?.report?.inventory.groups ?? []).map((g) => [g.name, g]));
  const wantedGroups = new Set((desired?.groups ?? []).map((g) => g.name));
  const deletingGroups = [...localGroups.values()].filter((g) => g.managed && !wantedGroups.has(g.name));
  const groupFailures = new Map(
    (detail?.report?.results?.groups ?? []).filter((r) => r.status === 'failed').map((r) => [r.name, r.error ?? '']),
  );

  return (
    <div className="machine-page">
      <div className="page-header">
        <button type="button" className="btn btn-ghost btn-sm" onClick={onBack}>
          <Icon name="back" /> Machines
        </button>
        <h2 className="truncate">{host.name}</h2>
        <span className={`badge ${host.online ? 'badge-ok' : 'badge-muted'}`}>
          {host.online ? 'Online' : 'Offline'}
        </span>
      </div>

      {trust?.state === 'tampered' && (
        <p className="form-error spaced-below" role="alert">
          This machine's key no longer matches the one you confirmed. The server may have been tampered with. Don't make
          changes to it; remove it and enroll it again after checking the server.
        </p>
      )}
      {stateError && (
        <p className="form-error spaced-below" role="alert">
          {stateError}
        </p>
      )}

      {trust?.state === 'pending' && (
        <section className="card spaced-below">
          <h3>Confirm this machine</h3>
          <p className="meta spaced-below">
            The machine connected but isn't trusted yet. Enter the agent key fingerprint it printed when it enrolled.
          </p>
          <ConfirmFingerprint api={api} host={host} signingKey={signingKey} onTrusted={onChanged} />
        </section>
      )}

      <section className="card spaced-below">
        <div className="card-header">
          <h3>Users managed here</h3>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setDialog({ kind: 'create' })}
            disabled={!canManage || !detail?.report}
            title={!canManage ? 'Confirm the machine first' : undefined}
          >
            <Icon name="plus" /> New user
          </button>
        </div>

        {refused && (
          <p className="form-error spaced-below" role="alert">
            The machine refused the latest changes: {refused}
          </p>
        )}
        {oldAgent && (
          <p className="form-error spaced-below" role="alert">
            {host.name} reports agent {host.agent_version}, which can’t apply these changes (it needs{' '}
            {MIN_AGENT_VERSION} or later). Copy the latest agent/ folder to the machine, run sudo ./install.sh, then
            sudo systemctl daemon-reload and sudo systemctl restart pm-agent. If you already did, an old agent process
            is still running: check with pgrep -af pm-agent.
          </p>
        )}
        {!oldAgent && !driftAgent && detail?.report && (
          <p className="meta spaced-below">
            Agent {host.agent_version} can’t report changes made on the machine by hand or adopt existing users. Upgrade
            it to {DRIFT_AGENT_VERSION} for that.
          </p>
        )}
        {pending && !refused && !oldAgent && (
          <p className="notice">
            <span className="spinner" aria-hidden="true" />
            {host.online
              ? `Waiting for ${host.name} to apply the changes…`
              : `${host.name} is offline. Changes are applied when it next checks in.`}
          </p>
        )}

        {loadError ? (
          <p className="form-error">{loadError}</p>
        ) : !detail || (!desired && !stateError) ? (
          <p className="meta">Loading…</p>
        ) : !detail.report ? (
          <p className="meta">The agent hasn't reported yet. Start it with sudo systemctl enable --now pm-agent.</p>
        ) : !desired || (desired.users.length === 0 && deleting.length === 0) ? (
          <p className="meta">
            No users created from here yet. New users get a password saved in your vault, and can be locked or deleted
            here later.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Status</th>
                  <th>Groups</th>
                  <th>SSH keys</th>
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {desired.users.map((u) => (
                  <ManagedRow
                    key={u.name}
                    user={u}
                    local={byName.get(u.name)}
                    sync={syncState(u.name, desired, detail)}
                    busy={busyUser === u.name}
                    disabled={!canManage}
                    onEdit={() => setDialog({ kind: 'edit', user: u })}
                    onPassword={() => setDialog({ kind: 'password', user: u })}
                    onLock={() => setLocked(u, !u.locked)}
                    onDelete={() => setDialog({ kind: 'delete', user: u })}
                    onReview={(items) => setDialog({ kind: 'drift', target: 'user', name: u.name, items })}
                  />
                ))}
                {deleting.map((d) => (
                  <tr key={d.name} className="row-muted">
                    <td>
                      <span className="mono">{d.name}</span>
                    </td>
                    <td colSpan={4}>
                      <span className="badge badge-muted">Being deleted</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {detail?.report && desired && (
        <section className="card spaced-below">
          <div className="card-header">
            <h3>Groups managed here</h3>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setDialog({ kind: 'createGroup' })}
              disabled={!canManage}
              title={!canManage ? 'Confirm the machine first' : undefined}
            >
              <Icon name="plus" /> New group
            </button>
          </div>
          {desired.groups.length === 0 && deletingGroups.length === 0 ? (
            <p className="meta">
              Users can be added to {(detail.report.inventory.limits?.groups ?? []).join(', ') || 'the groups'} allowed
              in /etc/pm-agent/agent.conf. Create a group here when they need one of their own, such as for a shared
              project directory.
            </p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Status</th>
                    <th>Members</th>
                    <th>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {desired.groups.map((g) => (
                    <GroupRow
                      key={g.name}
                      group={g}
                      local={localGroups.get(g.name)}
                      sync={groupSyncState(g.name, desired, detail)}
                      disabled={!canManage}
                      onDelete={() => setDialog({ kind: 'deleteGroup', group: g })}
                      onReview={(items) => setDialog({ kind: 'drift', target: 'group', name: g.name, items })}
                    />
                  ))}
                  {deletingGroups.map((g) => (
                    <tr key={g.name} className="row-muted">
                      <td>
                        <span className="mono">{g.name}</span>
                      </td>
                      <td colSpan={3}>
                        {groupFailures.has(g.name) ? (
                          <span className="badge badge-danger" title={groupFailures.get(g.name)}>
                            Could not delete
                          </span>
                        ) : (
                          <span className="badge badge-muted">Being deleted</span>
                        )}
                        {groupFailures.get(g.name) && (
                          <span className="meta text-danger"> {groupFailures.get(g.name)}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {detail?.report && (
        <section className="card spaced-below">
          <h3>Other users on this machine</h3>
          <p className="meta spaced-below">
            Created outside the password manager, so they are shown but not changed. Reported{' '}
            {formatRelative(detail.report.received_at)}.
          </p>
          <UsersTable
            users={others}
            adopt={
              desired
                ? {
                    disabledReason: !canManage
                      ? 'Confirm the machine first'
                      : !driftAgent
                        ? `Needs agent ${DRIFT_AGENT_VERSION} or later`
                        : null,
                    problem: (u) => adoptProblem(u, desired, detail.report),
                    onAdopt: (u) => setDialog({ kind: 'adopt', user: userFromMachine(u, desired, detail.report) }),
                  }
                : undefined
            }
          />
        </section>
      )}

      <section className="card spaced-below">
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
          <dt>Changes</dt>
          <dd>
            Version {desired?.generation ?? '…'} published, {detail?.report?.applied_generation ?? 0} applied
          </dd>
        </dl>
      </section>

      {events.length > 0 && (
        <section className="card spaced-below">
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

      <section className="card">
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
          <button type="button" className="btn btn-danger-text" onClick={() => setConfirmRemove(true)}>
            Remove machine
          </button>
        )}
        {removeError && (
          <p className="form-error spaced-above" role="alert">
            {removeError}
          </p>
        )}
      </section>

      {dialog &&
        desired &&
        detail &&
        (dialog.kind === 'create' ||
          dialog.kind === 'edit' ||
          dialog.kind === 'password' ||
          dialog.kind === 'adopt') && (
          <UserDialog
            mode={dialog}
            host={host}
            signingKey={signingKey}
            desired={desired}
            report={detail.report}
            onSavePassword={onSavePassword}
            onSubmit={async (user) => {
              await publish({ kind: 'put', user });
              notify(
                dialog.kind === 'create'
                  ? `${user.name} will be created on ${host.name}.`
                  : dialog.kind === 'adopt'
                    ? `${user.name} will be managed from here from now on.`
                    : dialog.kind === 'password'
                      ? `New password for ${user.name} saved and sent to ${host.name}.`
                      : `Changes to ${user.name} sent to ${host.name}.`,
              );
            }}
            onClose={() => setDialog(null)}
          />
        )}
      {dialog?.kind === 'delete' && (
        <DeleteUserDialog
          user={dialog.user}
          host={host}
          onSubmit={async (removeHome, killSessions) => {
            await publish({ kind: 'delete', name: dialog.user.name, removeHome, killSessions });
            notify(`${dialog.user.name} will be deleted from ${host.name}.`);
            // Platform mode: a password given to someone for this account goes with it.
            await assigner
              ?.revoke(machineRef(host.id, dialog.user.name))
              .catch(() => notify('The copy given to a user could not be removed.', 'error'));
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'drift' && desired && (
        <DriftDialog
          kind={dialog.target}
          name={dialog.name}
          host={host}
          items={dialog.items}
          onReapply={async () => {
            if (dialog.target === 'user') {
              const user = desired.users.find((u) => u.name === dialog.name);
              if (user) await publish({ kind: 'put', user: reapplyUser(user, desired) });
            } else {
              const group = desired.groups.find((g) => g.name === dialog.name);
              if (group) await publish({ kind: 'putGroup', group: { ...group, reapply: desired.generation + 1 } });
            }
            notify(`${dialog.name} will be changed back on ${host.name}.`);
          }}
          onAccept={async () => {
            const user = desired.users.find((u) => u.name === dialog.name);
            if (user) await publish({ kind: 'put', user: acceptDrift(user, dialog.items, desired) });
            notify(`The app now has ${host.name}’s settings for ${dialog.name}.`);
          }}
          onStopManaging={async () => {
            await publish(
              dialog.target === 'user'
                ? { kind: 'delete', name: dialog.name, removeHome: false, killSessions: false }
                : { kind: 'deleteGroup', name: dialog.name },
            );
            notify(`${dialog.name} is no longer managed on ${host.name}.`);
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'createGroup' && desired && detail && (
        <GroupDialog
          host={host}
          desired={desired}
          report={detail.report}
          onSubmit={async (group) => {
            await publish({ kind: 'putGroup', group });
            notify(`Group ${group.name} will be created on ${host.name}.`);
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'deleteGroup' && desired && (
        <DeleteGroupDialog
          group={dialog.group}
          members={desired.users.filter((u) => u.groups.includes(dialog.group.name)).map((u) => u.name)}
          host={host}
          onSubmit={async () => {
            await publish({ kind: 'deleteGroup', name: dialog.group.name });
            notify(`Group ${dialog.group.name} will be deleted from ${host.name}.`);
          }}
          onClose={() => setDialog(null)}
        />
      )}
    </div>
  );
}

interface GroupRowProps {
  group: DocGroup;
  local: InventoryGroup | undefined;
  sync: SyncState;
  disabled: boolean;
  onDelete: () => void;
  onReview: (items: DriftItem[]) => void;
}

function GroupRow({ group, local, sync, disabled, onDelete, onReview }: GroupRowProps) {
  return (
    <tr>
      <td>
        <div className="user-cell">
          <span className="mono">{group.name}</span>
          <span className="meta">GID {local?.gid ?? group.gid ?? 'next free'}</span>
          {sync.state === 'failed' && <span className="meta text-danger">{sync.error}</span>}
        </div>
      </td>
      <td>{sync.state === 'synced' ? <span className="badge badge-ok">Created</span> : <SyncBadge sync={sync} />}</td>
      <td>{local?.members.length ? local.members.join(', ') : '—'}</td>
      <td>
        <div className="row-actions">
          {sync.state === 'drift' && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => onReview(sync.items)}
              disabled={disabled}
            >
              Review
            </button>
          )}
          <button
            type="button"
            className="icon-btn danger"
            onClick={onDelete}
            disabled={disabled}
            aria-label={`Delete group ${group.name}`}
            title="Delete group"
          >
            <Icon name="trash" />
          </button>
        </div>
      </td>
    </tr>
  );
}

function SyncBadge({ sync }: { sync: SyncState }) {
  switch (sync.state) {
    case 'pending':
      return <span className="badge badge-muted">Pending</span>;
    case 'failed':
      return (
        <span className="badge badge-danger" title={sync.error}>
          Failed
        </span>
      );
    case 'unconfirmed':
      return (
        <span
          className="badge badge-warn"
          title="The machine has this user but its agent doesn't report it as managed. After an upgrade, check that only the new agent is running."
        >
          Not confirmed
        </span>
      );
    case 'drift':
      return (
        <span className="badge badge-warn" title="Changed on the machine by hand: review to decide what to keep">
          Changed on machine
        </span>
      );
    case 'missing':
      return (
        <span className="badge badge-warn" title="The machine doesn't report this user">
          Not on machine
        </span>
      );
    default:
      return null;
  }
}

interface ManagedRowProps {
  user: DocUser;
  local: InventoryUser | undefined;
  sync: SyncState;
  busy: boolean;
  disabled: boolean;
  onEdit: () => void;
  onPassword: () => void;
  onLock: () => void;
  onDelete: () => void;
  onReview: (items: DriftItem[]) => void;
}

function ManagedRow({
  user,
  local,
  sync,
  busy,
  disabled,
  onEdit,
  onPassword,
  onLock,
  onDelete,
  onReview,
}: ManagedRowProps) {
  // What the machine should have; memberships added there by hand are shown too, as they're kept.
  const extra = local?.groups.filter((g) => g !== user.name && g !== 'sudo' && !user.groups.includes(g)) ?? [];
  const groups = [...user.groups, ...extra];
  const today = new Date().toISOString().slice(0, 10);
  const keysOnMachine = local?.ssh_key_count ?? null;
  return (
    <tr>
      <td>
        <div className="user-cell">
          <span className="mono">{user.name}</span>
          {user.gecos && <span className="meta">{user.gecos}</span>}
          {user.adopted && <span className="meta">Adopted</span>}
          {user.expires && (
            <span className={`meta${user.expires <= today ? ' text-danger' : ''}`}>
              {user.expires <= today ? 'Expired' : 'Expires'} {formatDate(user.expires)}
            </span>
          )}
          {sync.state === 'failed' && <span className="meta text-danger">{sync.error}</span>}
        </div>
      </td>
      <td>
        <div className="badge-stack">
          {user.locked ? (
            <span className="badge badge-warn">Locked</span>
          ) : (
            <span className="badge badge-ok">Active</span>
          )}
          <SyncBadge sync={sync} />
        </div>
      </td>
      <td>
        {user.sudo && <span className="badge badge-accent">sudo</span>} {groups.join(', ') || (user.sudo ? '' : '—')}
      </td>
      <td>
        <span
          title={
            keysOnMachine !== null && keysOnMachine > user.ssh_keys.length
              ? `${keysOnMachine} on the machine, including keys added there by hand`
              : undefined
          }
        >
          {user.ssh_keys.length}
          {keysOnMachine !== null &&
            keysOnMachine > user.ssh_keys.length &&
            ` (+${keysOnMachine - user.ssh_keys.length})`}
        </span>
      </td>
      <td>
        <div className="row-actions">
          {sync.state === 'drift' && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onReview(sync.items)}
              disabled={disabled}
            >
              Review
            </button>
          )}
          <button type="button" className="btn btn-ghost btn-sm" onClick={onEdit} disabled={disabled}>
            Edit
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onPassword} disabled={disabled}>
            New password
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onLock} disabled={disabled || busy}>
            {user.locked ? 'Unlock' : 'Lock'}
          </button>
          <button
            type="button"
            className="icon-btn danger"
            onClick={onDelete}
            disabled={disabled}
            aria-label={`Delete ${user.name}`}
            title="Delete user"
          >
            <Icon name="trash" />
          </button>
        </div>
      </td>
    </tr>
  );
}

function userStatus(user: InventoryUser, today: string): { label: string; tone: string } {
  if (user.account_expires && user.account_expires <= today) return { label: 'Expired', tone: 'badge-danger' };
  if (user.locked && user.password_set) return { label: 'Locked', tone: 'badge-warn' };
  if (!user.password_set) return { label: 'No password', tone: 'badge-muted' };
  return { label: 'Active', tone: 'badge-ok' };
}

interface AdoptAction {
  /** Why no user can be adopted right now, or null. */
  disabledReason: string | null;
  problem: (user: InventoryUser) => string | null;
  onAdopt: (user: InventoryUser) => void;
}

function UsersTable({ users, adopt }: { users: InventoryUser[]; adopt?: AdoptAction }) {
  if (users.length === 0) return <p className="meta">None (only UIDs 1000–59999 are shown).</p>;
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
            {adopt && (
              <th>
                <span className="sr-only">Actions</span>
              </th>
            )}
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
                {adopt && (
                  <td>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => adopt.onAdopt(u)}
                        disabled={Boolean(adopt.disabledReason || adopt.problem(u))}
                        title={adopt.disabledReason ?? adopt.problem(u) ?? 'Manage this user from the app'}
                      >
                        Adopt
                      </button>
                    </div>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
