import { useCallback, useEffect, useState } from 'react';
import { ApiError, type AuditEvent, type HostDetail, type HostInfo, type VaultApi, type WindowsUser } from '../lib/api';
import { startCommand, windowsOutOfSupport, windowsReport, type AdminSigningKey, type HostTrust } from '../lib/fleet';
import { formatDate, formatDateTime, formatRelative } from '../lib/format';
import { ConfirmFingerprint } from './ConfirmFingerprint';
import { Icon } from './Icon';
import { RecentActivity, RemoveMachine } from './MachineParts';

interface WindowsMachinePageProps {
  api: VaultApi;
  host: HostInfo;
  trust: HostTrust | undefined;
  signingKey: AdminSigningKey;
  onBack: () => void;
  onChanged: () => void;
  onRemoved: (host: HostInfo) => void;
}

/** A Windows machine (milestone W1): its accounts, groups and password policy, read-only. */
export function WindowsMachinePage({
  api,
  host,
  trust,
  signingKey,
  onBack,
  onChanged,
  onRemoved,
}: WindowsMachinePageProps) {
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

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
    }
  }, [api, host.id]);

  useEffect(() => {
    load();
  }, [load, host.trusted_at, host.last_seen_at]);

  const report = windowsReport(detail);
  const inventory = report?.inventory;
  const today = new Date().toISOString().slice(0, 10);
  // People's accounts first; built-in ones (Administrator, Guest...) after them.
  const users = [...(inventory?.users ?? [])].sort((a, b) => Number(a.builtin) - Number(b.builtin));
  const allowed = new Set(inventory?.limits?.groups ?? []);
  const groups = (inventory?.groups ?? []).filter((g) => g.members.length > 0 || allowed.has(g.name));
  const hiddenGroups = (inventory?.groups.length ?? 0) - groups.length;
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
          This machine's key no longer matches the one you confirmed. The server may have been tampered with. Remove it
          and enroll it again after checking the server.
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
        <h3>Accounts on this machine</h3>
        <p className="meta spaced-below">
          Windows machines are shown read-only for now. Creating accounts and setting passwords from here comes in the
          next version.
          {report && <> Reported {formatRelative(report.received_at)}.</>}
        </p>
        {loadError ? (
          <p className="form-error">{loadError}</p>
        ) : !detail ? (
          <p className="meta">Loading…</p>
        ) : !report ? (
          <p className="meta">
            The agent hasn't reported yet. Start it in an administrator PowerShell with {startCommand('windows')}.
          </p>
        ) : (
          <AccountsTable users={users} today={today} />
        )}
      </section>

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

      <RecentActivity events={events} />

      <RemoveMachine api={api} host={host} keeps="Accounts already on it stay" onRemoved={onRemoved} />
    </div>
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

function AccountsTable({ users, today }: { users: WindowsUser[]; today: string }) {
  if (users.length === 0) return <p className="meta">No local accounts reported.</p>;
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
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
