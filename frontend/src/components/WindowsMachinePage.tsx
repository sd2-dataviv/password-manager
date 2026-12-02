import { useCallback, useEffect, useState } from 'react';
import {
  ApiError,
  type AuditEvent,
  type DriftItem,
  type HostDetail,
  type HostInfo,
  type VaultApi,
  type WindowsUser,
} from '../lib/api';
import { machineRef } from '../lib/assign';
import { startCommand, windowsOutOfSupport, windowsReport, type AdminSigningKey, type HostTrust } from '../lib/fleet';
import { formatDate, formatDateTime, formatRelative } from '../lib/format';
import type { SyncState } from '../lib/hostState';
import {
  acceptWindowsDrift,
  loadWindowsState,
  nextWindowsState,
  publishWindowsState,
  reapplyWindowsUser,
  userFromWindowsMachine,
  WINDOWS_DRIFT_AGENT_VERSION,
  WINDOWS_MANAGE_AGENT_VERSION,
  windowsAdoptProblem,
  windowsAgentCanManage,
  windowsAgentHasDrift,
  windowsDocumentError,
  windowsGroupNameProblem,
  windowsGroupSyncState,
  windowsSyncState,
  type WinChange,
  type WinDocGroup,
  type WinDocUser,
  type WindowsDesiredState,
} from '../lib/windowsState';
import { useAssigner } from './AssignContext';
import { ConfirmFingerprint } from './ConfirmFingerprint';
import { DriftDialog } from './DriftDialog';
import { DeleteGroupDialog } from './GroupDialog';
import { Icon } from './Icon';
import { RecentActivity, RemoveMachine } from './MachineParts';
import { useToast } from './Toast';
import type { SavePassword } from './UserDialog';
import {
  DeleteWindowsUserDialog,
  WindowsGroupDialog,
  WindowsUserDialog,
  type WindowsUserDialogMode,
} from './WindowsUserDialog';

const PENDING_REFRESH_MS = 4_000;

interface WindowsMachinePageProps {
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
  | WindowsUserDialogMode
  | { kind: 'delete'; user: WinDocUser }
  | { kind: 'createGroup' }
  | { kind: 'deleteGroup'; group: WinDocGroup }
  | { kind: 'drift'; target: 'account' | 'group'; name: string; items: DriftItem[] };

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** A Windows machine: the accounts and groups managed from here (W2), and everything else it reports. */
export function WindowsMachinePage({
  api,
  host,
  trust,
  signingKey,
  onBack,
  onChanged,
  onRemoved,
  onSavePassword,
}: WindowsMachinePageProps) {
  const notify = useToast();
  const assigner = useAssigner();
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [desired, setDesired] = useState<WindowsDesiredState | null>(null);
  const [stateError, setStateError] = useState<string | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [busyUser, setBusyUser] = useState<string | null>(null);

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
      setDesired(await loadWindowsState(api, host.id, signingKey));
      setStateError(null);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        setStateError(err instanceof Error ? err.message : 'Could not load the accounts of this machine.');
      }
    }
  }, [api, host.id, signingKey]);

  useEffect(() => {
    load();
  }, [load, host.trusted_at, host.last_seen_at]);

  const report = windowsReport(detail);
  const inventory = report?.inventory ?? null;
  const applied = report?.applied_generation ?? 0;

  // While the machine catches up, check more often so statuses update without a reload.
  const pending = Boolean(detail && desired && applied < desired.generation);
  useEffect(() => {
    if (!pending) return;
    const timer = window.setInterval(load, PENDING_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [pending, load]);

  const canAgent = windowsAgentCanManage(host.agent_version);
  // Agent 0.6 applies changes but doesn't report changes made on the machine by hand (0.7 does).
  const driftAgent = windowsAgentHasDrift(host.agent_version);
  const canManage =
    trust?.state === 'verified' && desired !== null && detail !== null && !stateError && canAgent && !!report;

  async function publish(change: WinChange) {
    if (!desired || !detail) throw new Error('Still loading.');
    const next = nextWindowsState(desired, change, inventory, applied);
    try {
      await publishWindowsState(api, signingKey, next);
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

  async function setDisabled(user: WinDocUser, disabled: boolean) {
    setBusyUser(user.name);
    try {
      await publish({ kind: 'put', user: { ...user, disabled } });
      notify(`${user.name} will be ${disabled ? 'disabled' : 'enabled'} on ${host.name}.`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Could not save the change.', 'error');
    } finally {
      setBusyUser(null);
    }
  }

  async function reapply(user: WinDocUser) {
    if (!desired) return;
    setBusyUser(user.name);
    try {
      await publish({ kind: 'put', user: reapplyWindowsUser(user, desired) });
      notify(`${user.name} will be set up again on ${host.name}.`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Could not save the change.', 'error');
    } finally {
      setBusyUser(null);
    }
  }

  const today = new Date().toISOString().slice(0, 10);
  const local = (name: string) => inventory?.users.find((u) => same(u.name, name));
  const managedNames = [...(desired?.users ?? []), ...(desired?.deleted ?? [])].map((u) => u.name);
  // People's accounts first; built-in ones (Administrator, Guest...) after them.
  const others = [...(inventory?.users ?? [])]
    .filter((u) => !u.managed && !managedNames.some((n) => same(n, u.name)))
    .sort((a, b) => Number(a.builtin) - Number(b.builtin));
  const deleting = (desired?.deleted ?? []).filter((d) => local(d.name)?.managed);
  const refused = desired && detail ? windowsDocumentError(desired, detail) : null;
  const allowed = new Set(inventory?.limits?.groups ?? []);
  const appGroups = desired?.groups ?? [];
  const isAppGroup = (name: string) => appGroups.some((g) => same(g.name, name));
  const groups = (inventory?.groups ?? []).filter(
    (g) => !isAppGroup(g.name) && !g.managed && (g.members.length > 0 || allowed.has(g.name)),
  );
  const hiddenGroups =
    (inventory?.groups ?? []).filter((g) => !isAppGroup(g.name) && !g.managed).length - groups.length;
  const deletingGroups = (inventory?.groups ?? []).filter((g) => g.managed && !isAppGroup(g.name));
  const groupFailures = new Map(
    (report?.results?.groups ?? []).filter((r) => r.status === 'failed').map((r) => [r.name, r.error ?? '']),
  );
  const policy = inventory?.policy;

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

      {windowsOutOfSupport(host) && (
        <p className="form-error spaced-below" role="alert">
          {host.os_name} no longer gets security updates from Microsoft (support ended on 14 October 2025). Upgrade it
          to Windows 11, or enroll it in Extended Security Updates.
        </p>
      )}

      <section className="card spaced-below">
        <div className="card-header">
          <h3>Accounts managed here</h3>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setDialog({ kind: 'create' })}
            disabled={!canManage}
            title={
              !canAgent
                ? `Needs agent ${WINDOWS_MANAGE_AGENT_VERSION} or later`
                : !canManage
                  ? 'Confirm the machine first'
                  : undefined
            }
          >
            <Icon name="plus" /> New account
          </button>
        </div>

        {refused && (
          <p className="form-error spaced-below" role="alert">
            The machine refused the latest changes: {refused}
          </p>
        )}
        {!canAgent && report && (
          <p className="form-error spaced-below" role="alert">
            {host.name} runs agent {host.agent_version}, which only reports. Install pm-agent{' '}
            {WINDOWS_MANAGE_AGENT_VERSION} or later on it (run the new .msi; the enrollment is kept) to manage its
            accounts from here.
          </p>
        )}
        {canAgent && !driftAgent && report && (
          <p className="meta spaced-below">
            Agent {host.agent_version} can’t report changes made on the machine by hand. Upgrade it to{' '}
            {WINDOWS_DRIFT_AGENT_VERSION} for that.
          </p>
        )}
        {pending && !refused && (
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
        ) : !report ? (
          <p className="meta">
            The agent hasn't reported yet. Start it in an administrator PowerShell with {startCommand('windows')}.
          </p>
        ) : !desired || (desired.users.length === 0 && deleting.length === 0) ? (
          <p className="meta">
            No accounts created from here yet. New accounts get a password saved in your vault, and can be disabled or
            deleted here later. Accounts already on the machine are listed below and aren’t changed.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Status</th>
                  <th>Groups</th>
                  <th>Password</th>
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
                    local={local(u.name)}
                    sync={windowsSyncState(u.name, desired, detail)}
                    today={today}
                    busy={busyUser === u.name}
                    disabled={!canManage}
                    onEdit={() => setDialog({ kind: 'edit', user: u })}
                    onPassword={() => setDialog({ kind: 'password', user: u })}
                    onDisable={() => setDisabled(u, !u.disabled)}
                    onReapply={() => reapply(u)}
                    onReview={(items) => setDialog({ kind: 'drift', target: 'account', name: u.name, items })}
                    onDelete={() => setDialog({ kind: 'delete', user: u })}
                  />
                ))}
                {deleting.map((d) => {
                  const failure = report.results?.users.find((r) => same(r.name, d.name) && r.status === 'failed');
                  return (
                    <tr key={d.name} className="row-muted">
                      <td>{d.name}</td>
                      <td colSpan={4}>
                        {failure ? (
                          <>
                            <span className="badge badge-danger">Could not delete</span>{' '}
                            <span className="meta text-danger">{failure.error}</span>
                          </>
                        ) : (
                          <span className="badge badge-muted">Being deleted</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {report && desired && (
        <section className="card spaced-below">
          <div className="card-header">
            <h3>Groups managed here</h3>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setDialog({ kind: 'createGroup' })}
              disabled={!canManage}
            >
              <Icon name="plus" /> New group
            </button>
          </div>
          {appGroups.length === 0 && deletingGroups.length === 0 ? (
            <p className="meta">
              Accounts can be added to {[...allowed].join(', ') || 'the groups'} allowed in this machine’s agent.conf.
              Create a local group here when accounts need one of their own, such as for a shared folder.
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
                  {appGroups.map((g) => {
                    const sync = windowsGroupSyncState(g.name, desired, detail!);
                    const onMachine = inventory?.groups.find((x) => same(x.name, g.name));
                    return (
                      <tr key={g.name}>
                        <td>
                          <div className="user-cell">
                            <span>{g.name}</span>
                            {sync.state === 'failed' && <span className="meta text-danger">{sync.error}</span>}
                          </div>
                        </td>
                        <td>
                          {sync.state === 'synced' ? (
                            <span className="badge badge-ok">Created</span>
                          ) : (
                            <SyncBadge sync={sync} />
                          )}
                        </td>
                        <td>{onMachine?.members.join(', ') || '—'}</td>
                        <td>
                          <div className="row-actions">
                            {sync.state === 'drift' && (
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                disabled={!canManage}
                                onClick={() =>
                                  setDialog({ kind: 'drift', target: 'group', name: g.name, items: sync.items })
                                }
                              >
                                Review
                              </button>
                            )}
                            {sync.state === 'missing' && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                disabled={!canManage}
                                onClick={() =>
                                  publish({
                                    kind: 'putGroup',
                                    group: { ...g, reapply: desired.generation + 1 },
                                  }).then(
                                    () => notify(`Group ${g.name} will be created again on ${host.name}.`),
                                    (err) => notify(err instanceof Error ? err.message : 'Could not save.', 'error'),
                                  )
                                }
                              >
                                Create again
                              </button>
                            )}
                            <button
                              type="button"
                              className="icon-btn danger"
                              onClick={() => setDialog({ kind: 'deleteGroup', group: g })}
                              disabled={!canManage}
                              aria-label={`Delete group ${g.name}`}
                              title="Delete group"
                            >
                              <Icon name="trash" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {deletingGroups.map((g) => (
                    <tr key={g.name} className="row-muted">
                      <td>{g.name}</td>
                      <td colSpan={3}>
                        {groupFailures.has(g.name) ? (
                          <>
                            <span className="badge badge-danger">Could not delete</span>{' '}
                            <span className="meta text-danger">{groupFailures.get(g.name)}</span>
                          </>
                        ) : (
                          <span className="badge badge-muted">Being deleted</span>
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

      {report && (
        <section className="card spaced-below">
          <h3>Other accounts on this machine</h3>
          <p className="meta spaced-below">
            Created outside the password manager. They aren’t changed unless you adopt them. Reported{' '}
            {formatRelative(report.received_at)}.
          </p>
          <AccountsTable
            users={others}
            today={today}
            adopt={
              desired
                ? {
                    disabledReason: !canManage
                      ? canAgent
                        ? 'Confirm the machine first'
                        : `Needs agent ${WINDOWS_MANAGE_AGENT_VERSION} or later`
                      : null,
                    problem: (u) => windowsAdoptProblem(u, desired, inventory),
                    onAdopt: (u) => setDialog({ kind: 'adopt', user: userFromWindowsMachine(u, desired, inventory) }),
                  }
                : undefined
            }
          />
        </section>
      )}

      {inventory && (
        <section className="card spaced-below">
          <h3>Groups</h3>
          <p className="meta spaced-below">
            Groups with members
            {allowed.size > 0 && <>, and the groups this machine's agent.conf lets the app use (marked “Allowed”)</>}.
            {hiddenGroups > 0 && ` ${hiddenGroups} empty groups are not shown.`}
          </p>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Group</th>
                  <th>Members</th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.sid || g.name}>
                    <td>
                      <div className="user-cell">
                        <span>
                          {g.name} {allowed.has(g.name) && <span className="badge badge-accent">Allowed</span>}
                        </span>
                        {g.local_name && <span className="meta">{g.local_name}</span>}
                      </div>
                    </td>
                    <td>{g.members.join(', ') || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
          <dt>Computer name</dt>
          <dd>{host.hostname}</dd>
          <dt>System</dt>
          <dd>
            {host.os_name} {host.os_version} · agent {host.agent_version}
          </dd>
          {inventory && (
            <>
              <dt>Remote Desktop</dt>
              <dd>
                {inventory.remote_desktop
                  ? 'Available to members of Remote Desktop Users and Administrators'
                  : 'Not available: Home editions can’t accept Remote Desktop connections'}
              </dd>
            </>
          )}
          {policy && (
            <>
              <dt>Password policy</dt>
              <dd>
                {policy.min_length ? `At least ${policy.min_length} characters` : 'No minimum length'} ·{' '}
                {policy.max_age_days ? `expires after ${policy.max_age_days} days` : 'never expires'}
                {policy.history ? ` · last ${policy.history} can’t be reused` : ''}
              </dd>
            </>
          )}
          {inventory?.limits?.protected.length ? (
            <>
              <dt>Never changed</dt>
              <dd>{inventory.limits.protected.join(', ')}</dd>
            </>
          ) : null}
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
            Version {desired?.generation ?? '…'} published, {applied} applied
          </dd>
        </dl>
      </section>

      <RecentActivity events={events} />

      <RemoveMachine api={api} host={host} keeps="Accounts already on it stay" onRemoved={onRemoved} />

      {dialog &&
        desired &&
        (dialog.kind === 'create' ||
          dialog.kind === 'edit' ||
          dialog.kind === 'password' ||
          dialog.kind === 'adopt') && (
          <WindowsUserDialog
            mode={dialog}
            host={host}
            signingKey={signingKey}
            desired={desired}
            inventory={inventory}
            onSavePassword={onSavePassword}
            onSubmit={async (user) => {
              await publish({
                kind: 'put',
                user,
                was: dialog.kind === 'create' || dialog.kind === 'adopt' ? undefined : dialog.user.name,
              });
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
      {dialog?.kind === 'drift' && desired && (
        <DriftDialog
          kind={dialog.target}
          name={dialog.name}
          host={host}
          items={dialog.items}
          onReapply={async () => {
            if (dialog.target === 'account') {
              const user = desired.users.find((u) => same(u.name, dialog.name));
              if (user) await publish({ kind: 'put', user: reapplyWindowsUser(user, desired) });
            } else {
              const group = desired.groups.find((g) => same(g.name, dialog.name));
              if (group) await publish({ kind: 'putGroup', group: { ...group, reapply: desired.generation + 1 } });
            }
            notify(`${dialog.name} will be changed back on ${host.name}.`);
          }}
          onAccept={async () => {
            const user = desired.users.find((u) => same(u.name, dialog.name));
            if (user) await publish({ kind: 'put', user: acceptWindowsDrift(user, dialog.items, desired) });
            notify(`The app now has ${host.name}’s settings for ${dialog.name}.`);
          }}
          onStopManaging={async () => {
            await publish(
              dialog.target === 'account'
                ? { kind: 'delete', name: dialog.name, removeProfile: false, signOut: false }
                : { kind: 'deleteGroup', name: dialog.name },
            );
            notify(`${dialog.name} is no longer managed on ${host.name}.`);
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'delete' && (
        <DeleteWindowsUserDialog
          user={dialog.user}
          host={host}
          onSubmit={async (removeProfile, signOut) => {
            await publish({ kind: 'delete', name: dialog.user.name, removeProfile, signOut });
            notify(`${dialog.user.name} will be deleted from ${host.name}.`);
            // Platform mode: a password given to someone for this account goes with it.
            await assigner
              ?.revoke(machineRef(host.id, dialog.user.name))
              .catch(() => notify('The copy given to a user could not be removed.', 'error'));
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'createGroup' && desired && (
        <WindowsGroupDialog
          host={host}
          problem={(name) => windowsGroupNameProblem(name, desired, inventory)}
          onSubmit={async (name) => {
            await publish({ kind: 'putGroup', group: { name, reapply: null } });
            notify(`Group ${name} will be created on ${host.name}.`);
          }}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'deleteGroup' && desired && (
        <DeleteGroupDialog
          group={dialog.group}
          members={desired.users.filter((u) => u.groups.some((g) => same(g, dialog.group.name))).map((u) => u.name)}
          host={host}
          aftermath="Folders shared with the group are no longer available to its members."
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
          title="The machine has an account with this name, but its agent doesn't report it as managed (it was deleted and re-created there)."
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
        <span className="badge badge-warn" title="The machine doesn't report this account">
          Not on machine
        </span>
      );
    default:
      return null;
  }
}

interface ManagedRowProps {
  user: WinDocUser;
  local: WindowsUser | undefined;
  sync: SyncState;
  today: string;
  busy: boolean;
  disabled: boolean;
  onEdit: () => void;
  onPassword: () => void;
  onDisable: () => void;
  onReapply: () => void;
  onReview: (items: DriftItem[]) => void;
  onDelete: () => void;
}

function ManagedRow({
  user,
  local,
  sync,
  today,
  busy,
  disabled,
  onEdit,
  onPassword,
  onDisable,
  onReapply,
  onReview,
  onDelete,
}: ManagedRowProps) {
  // What the machine should have; memberships added there by hand are shown too, as they're kept.
  const extra =
    local?.groups.filter(
      (g) => g !== 'Administrators' && g !== 'Users' && !user.groups.some((x) => x.toLowerCase() === g.toLowerCase()),
    ) ?? [];
  const groups = [...user.groups, ...extra];
  // Like Ubuntu's chage -E: the account no longer works from that day on.
  const expired = user.expires !== null && user.expires <= today;
  return (
    <tr>
      <td>
        <div className="user-cell">
          <span>{user.name}</span>
          {user.full_name && <span className="meta">{user.full_name}</span>}
          {user.description && <span className="meta">{user.description}</span>}
          {user.expires && (
            <span className={`meta${expired ? ' text-danger' : ''}`}>
              {expired ? 'Expired' : 'Expires'} {formatDate(user.expires)}
            </span>
          )}
          {sync.state === 'failed' && <span className="meta text-danger">{sync.error}</span>}
        </div>
      </td>
      <td>
        <div className="badge-stack">
          {user.disabled ? (
            <span className="badge badge-muted">Disabled</span>
          ) : local?.locked_out ? (
            <span className="badge badge-warn" title="Too many wrong passwords; Windows unlocks it after a while">
              Locked out
            </span>
          ) : (
            <span className="badge badge-ok">Active</span>
          )}
          <SyncBadge sync={sync} />
        </div>
      </td>
      <td>
        {user.admin && <span className="badge badge-accent">Administrator</span>}{' '}
        {groups.join(', ') || (user.admin ? '' : '—')}
      </td>
      <td>
        {local?.must_change_password
          ? 'Must change at next sign-in'
          : local?.password_last_set
            ? `Set ${formatRelative(local.password_last_set)}`
            : user.password
              ? 'Set'
              : 'Not set'}
        {user.password_never_expires && ', never expires'}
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
          {sync.state === 'missing' && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={onReapply}
              disabled={disabled || busy}
              title="It was deleted on the machine. Create it again with these settings (it gets a new password)."
            >
              Create again
            </button>
          )}
          <button type="button" className="btn btn-ghost btn-sm" onClick={onEdit} disabled={disabled}>
            Edit
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onPassword} disabled={disabled}>
            New password
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onDisable} disabled={disabled || busy}>
            {user.disabled ? 'Enable' : 'Disable'}
          </button>
          <button
            type="button"
            className="icon-btn danger"
            onClick={onDelete}
            disabled={disabled}
            aria-label={`Delete ${user.name}`}
            title="Delete account"
          >
            <Icon name="trash" />
          </button>
        </div>
      </td>
    </tr>
  );
}

function accountStatus(user: WindowsUser, today: string): { label: string; tone: string } {
  if (user.disabled) return { label: 'Disabled', tone: 'badge-muted' };
  if (user.expires && user.expires <= today) return { label: 'Expired', tone: 'badge-danger' };
  if (user.locked_out) return { label: 'Locked out', tone: 'badge-warn' };
  return { label: 'Active', tone: 'badge-ok' };
}

function passwordSummary(user: WindowsUser): string {
  if (user.microsoft_account) return 'Microsoft account';
  if (user.must_change_password) return 'Must change at next sign-in';
  const parts = [];
  if (!user.password_required) parts.push('Not required');
  if (user.password_last_set) parts.push(`Set ${formatRelative(user.password_last_set)}`);
  if (user.password_never_expires) parts.push('never expires');
  return parts.join(', ') || '—';
}

interface AdoptAction {
  /** Why no account can be adopted right now, or null. */
  disabledReason: string | null;
  problem: (user: WindowsUser) => string | null;
  onAdopt: (user: WindowsUser) => void;
}

function AccountsTable({ users, today, adopt }: { users: WindowsUser[]; today: string; adopt?: AdoptAction }) {
  if (users.length === 0) return <p className="meta">None.</p>;
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Account</th>
            <th>Status</th>
            <th>Groups</th>
            <th>Password</th>
            <th>Last sign-in</th>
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
            const status = accountStatus(u, today);
            const others = u.groups.filter((g) => g !== 'Administrators' && g !== 'Users');
            return (
              <tr key={u.sid || u.name}>
                <td>
                  <div className="user-cell">
                    <span>
                      {u.name} {u.builtin && <span className="badge badge-muted">Built-in</span>}
                    </span>
                    {u.full_name && u.full_name !== u.name && <span className="meta">{u.full_name}</span>}
                  </div>
                </td>
                <td>
                  <span className={`badge ${status.tone}`}>{status.label}</span>
                </td>
                <td>
                  {u.admin && <span className="badge badge-accent">Administrator</span>}{' '}
                  {others.join(', ') || (u.admin ? '' : '—')}
                </td>
                <td>{passwordSummary(u)}</td>
                <td>
                  {u.last_logon ? (
                    <time dateTime={u.last_logon} title={formatDateTime(u.last_logon)}>
                      {formatRelative(u.last_logon)}
                    </time>
                  ) : (
                    'Never'
                  )}
                </td>
                <td>{u.expires ? formatDate(u.expires) : 'Never'}</td>
                {adopt && (
                  <td>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => adopt.onAdopt(u)}
                        disabled={Boolean(adopt.disabledReason || adopt.problem(u))}
                        title={adopt.disabledReason ?? adopt.problem(u) ?? 'Manage this account from the app'}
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
