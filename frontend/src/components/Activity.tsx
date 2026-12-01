import { useCallback, useEffect, useState } from 'react';
import { ApiError, type AuditEvent, type HostInfo, type VaultApi } from '../lib/api';
import { formatDateTime, formatRelative } from '../lib/format';
import { Icon } from './Icon';

const PAGE = 50;

const str = (value: unknown) => (typeof value === 'string' ? value : '');

/** One readable line per audit event. Unknown actions fall back to their raw name. */
export function describeEvent(e: AuditEvent): string {
  const machine = e.host_name ? `“${e.host_name}”` : 'a machine';
  switch (e.action) {
    case 'signing_key.created':
      return 'Admin signing key created';
    case 'enrollment_token.created':
      return `Enrollment command created for “${str(e.details.name)}”`;
    case 'host.enrolled':
      return `${machine} connected (${str(e.details.os)}, agent ${str(e.details.agent_version)})`;
    case 'host.trusted':
      return `${machine} confirmed`;
    case 'host.removed':
      return `${machine} removed`;
    case 'user.created': {
      const notes = [];
      if (e.details.sudo) notes.push('sudo');
      if (Array.isArray(e.details.groups) && e.details.groups.length) notes.push(e.details.groups.map(str).join(', '));
      if (Array.isArray(e.details.ssh_keys) && e.details.ssh_keys.length) {
        notes.push(`${e.details.ssh_keys.length} SSH key${e.details.ssh_keys.length === 1 ? '' : 's'}`);
      }
      if (e.details.locked) notes.push('locked');
      return `User ${e.target} created on ${machine}${notes.length ? ` (${notes.join('; ')})` : ''}`;
    }
    case 'user.updated': {
      const changes = Array.isArray(e.details.changes) ? e.details.changes.map(str).filter(Boolean) : [];
      return `User ${e.target} on ${machine}: ${changes.join(', ') || 'updated'}`;
    }
    case 'user.deleted':
      return `User ${e.target} deleted from ${machine}${e.details.remove_home ? ' with their home directory' : ''}`;
    case 'user.adopted':
      return `User ${e.target} on ${machine} adopted: now managed from here`;
    case 'group.reapplied':
      return `Group ${e.target} re-created on ${machine}`;
    case 'drift.detected': {
      const items = Array.isArray(e.details.items) ? (e.details.items as { field?: unknown }[]) : [];
      const fields = items.map((i) => str(i.field).replace('_', ' ')).filter(Boolean);
      const kind = e.details.kind === 'group' ? 'Group' : 'User';
      if (fields.includes('exists')) return `${kind} ${e.target} was deleted on ${machine} by hand`;
      return `${kind} ${e.target} was changed on ${machine} by hand: ${fields.join(', ')}`;
    }
    case 'group.created':
      return `Group ${e.target} created on ${machine}`;
    case 'group.deleted':
      return `Group ${e.target} deleted from ${machine}`;
    case 'changes.applied': {
      if (e.details.error) return `${machine} refused changes: ${str(e.details.error)}`;
      const names = (value: unknown) => Object.keys((value as Record<string, unknown> | null) ?? {});
      const list = (value: unknown) => (Array.isArray(value) ? value.map(str) : []);
      const failed = [...names(e.details.failed), ...names(e.details.groups_failed).map((g) => `group ${g}`)];
      const applied = [...list(e.details.applied), ...list(e.details.groups_applied).map((g) => `group ${g}`)];
      const parts = [];
      if (applied.length) parts.push(`applied changes to ${applied.join(', ')}`);
      if (failed.length) parts.push(`failed for ${failed.join(', ')}`);
      return `${machine} ${parts.join('; ') || 'is up to date'}`;
    }
    case 'vault.opened': {
      const who = str(e.details.email) || e.target;
      return e.details.purpose === 'assign' ? `${who}’s vault opened to give them a password` : `${who}’s vault opened`;
    }
    case 'vault.item_created':
      return e.details.assigned
        ? `Password given to ${str(e.details.email) || e.target} (read-only for them)`
        : `Password added to ${str(e.details.email) || e.target}’s vault`;
    case 'vault.item_updated':
      return `Password in ${str(e.details.email) || e.target}’s vault changed`;
    case 'vault.item_deleted':
      return `Password deleted from ${str(e.details.email) || e.target}’s vault`;
    default:
      return e.target ? `${e.action} (${e.target})` : e.action;
  }
}

interface ActivityProps {
  api: VaultApi;
  onError: (err: unknown) => void;
  /** Platform mode: several admins, so name the one who did it. */
  showActor?: boolean;
}

function actorLabel(e: AuditEvent, showActor: boolean): string {
  if (e.actor === 'agent') return 'by the machine';
  return showActor && e.actor_email ? `by ${e.actor_email}` : 'by you';
}

/** FR-18: the audit log, newest first, filterable by machine. Entries can't be edited or deleted. */
export function Activity({ api, onError, showActor = false }: ActivityProps) {
  const [hosts, setHosts] = useState<HostInfo[]>([]);
  const [hostId, setHostId] = useState('');
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [more, setMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  useEffect(() => {
    api.listHosts().then(setHosts, () => {});
  }, [api]);

  useEffect(() => {
    let cancelled = false;
    setEvents(null);
    api.listAudit({ hostId: hostId || undefined, limit: PAGE }).then(
      (page) => {
        if (cancelled) return;
        setEvents(page);
        setMore(page.length === PAGE);
      },
      (err: unknown) => {
        if (!cancelled) {
          setEvents([]);
          onError(err);
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [api, hostId, onError]);

  const loadMore = useCallback(async () => {
    if (!events?.length) return;
    setLoadingMore(true);
    try {
      const page = await api.listAudit({
        hostId: hostId || undefined,
        before: events[events.length - 1].id,
        limit: PAGE,
      });
      setEvents((prev) => [...(prev ?? []), ...page]);
      setMore(page.length === PAGE);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) onError(err);
    } finally {
      setLoadingMore(false);
    }
  }, [api, events, hostId, onError]);

  return (
    <>
      <div className="toolbar">
        <p className="meta">Every change to machines is recorded here and can't be edited or deleted.</p>
        <select
          className="select"
          value={hostId}
          onChange={(e) => setHostId(e.target.value)}
          aria-label="Filter by machine"
        >
          <option value="">All machines</option>
          {hosts.map((h) => (
            <option key={h.id} value={h.id}>
              {h.name}
            </option>
          ))}
        </select>
      </div>

      {events === null ? (
        <div className="empty">Loading…</div>
      ) : events.length === 0 ? (
        <div className="empty">
          <span className="empty-icon">
            <Icon name="activity" />
          </span>
          <p>No activity yet.</p>
        </div>
      ) : (
        <>
          <ul className="activity-list">
            {events.map((e) => (
              <li key={e.id}>
                <div className="activity-main">
                  <span>{describeEvent(e)}</span>
                  <span className="meta">
                    {actorLabel(e, showActor)}
                    {e.ip ? ` · ${e.ip}` : ''}
                    {e.outcome !== 'success' ? ` · ${e.outcome}` : ''}
                  </span>
                </div>
                <time className="meta" dateTime={e.occurred_at} title={formatDateTime(e.occurred_at)}>
                  {formatRelative(e.occurred_at)}
                </time>
              </li>
            ))}
          </ul>
          {more && (
            <div className="load-more">
              <button type="button" className="btn btn-ghost" onClick={loadMore} disabled={loadingMore}>
                {loadingMore ? 'Loading…' : 'Load more'}
              </button>
            </div>
          )}
        </>
      )}
    </>
  );
}
