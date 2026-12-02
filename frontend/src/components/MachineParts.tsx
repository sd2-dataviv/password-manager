import { useState } from 'react';
import type { AuditEvent, HostInfo, VaultApi } from '../lib/api';
import { formatDateTime, formatRelative } from '../lib/format';
import { describeEvent } from './Activity';

/** Sections shared by the Ubuntu and Windows machine pages. */

export function RecentActivity({ events }: { events: AuditEvent[] }) {
  if (events.length === 0) return null;
  return (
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
  );
}

interface RemoveMachineProps {
  api: VaultApi;
  host: HostInfo;
  /** What stays on the machine, e.g. "Users already on it stay". */
  keeps: string;
  onRemoved: (host: HostInfo) => void;
}

export function RemoveMachine({ api, host, keeps, onRemoved }: RemoveMachineProps) {
  const [confirming, setConfirming] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function remove() {
    setRemoving(true);
    setError(null);
    try {
      await api.removeHost(host.id);
      onRemoved(host);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove the machine.');
      setRemoving(false);
    }
  }

  return (
    <section className="card">
      {confirming ? (
        <div className="confirm-bar">
          <span>
            Remove “{host.name}”? {keeps}; it just stops receiving changes.
          </span>
          <div className="actions">
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setConfirming(false)}>
              Cancel
            </button>
            <button type="button" className="btn btn-danger btn-sm" onClick={remove} disabled={removing}>
              {removing ? 'Removing…' : 'Remove'}
            </button>
          </div>
        </div>
      ) : (
        <button type="button" className="btn btn-danger-text" onClick={() => setConfirming(true)}>
          Remove machine
        </button>
      )}
      {error && (
        <p className="form-error spaced-above" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
