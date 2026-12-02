import { useState } from 'react';
import type { DriftItem, HostInfo } from '../lib/api';
import { isGone, onlyStopManaging } from '../lib/hostState';
import { Modal } from './Modal';

const LABELS: Record<DriftItem['field'], string> = {
  exists: 'On the machine',
  uid: 'User ID',
  gid: 'Group ID',
  gecos: 'Full name',
  shell: 'Login shell',
  locked: 'Locked',
  expires: 'Account expires',
  max_days: 'Password expires after',
  warn_days: 'Expiry warning',
  sudo: 'Administrator (sudo)',
  groups: 'Groups',
  ssh_keys: 'SSH keys (managed)',
  sid: 'Security ID (SID)',
  full_name: 'Full name',
  description: 'Description',
  disabled: 'Disabled',
  password_never_expires: 'Password never expires',
  admin: 'Administrator',
};

function keyLabel(line: string): string {
  const [type, blob = '', ...comment] = line.split(' ');
  return `${type.replace(/^ssh-|^ecdsa-sha2-/, '')} …${blob.slice(-8)}${comment.length ? ` ${comment.join(' ')}` : ''}`;
}

/** A drifted value, readable. */
export function driftValue(field: DriftItem['field'], value: unknown): string {
  if (['exists', 'locked', 'sudo', 'disabled', 'password_never_expires', 'admin'].includes(field)) {
    return value ? 'Yes' : 'No';
  }
  if (field === 'expires') return value === '1970-01-01' ? 'Expired' : typeof value === 'string' ? value : 'Never';
  if (field === 'max_days') return typeof value === 'number' ? `${value} days` : 'Never';
  if (field === 'warn_days') return typeof value === 'number' ? `${value} days` : '7 days (default)';
  if (field === 'groups') return Array.isArray(value) && value.length ? value.join(', ') : 'None';
  if (field === 'ssh_keys') {
    if (!Array.isArray(value)) return 'Can’t be read (the pm-agent markers were edited)';
    return value.length ? `${value.length} key${value.length === 1 ? '' : 's'}` : 'None';
  }
  if (value === null || value === undefined || value === '') return '(none)';
  return String(value);
}

function KeyChanges({ expected, actual }: { expected: unknown; actual: unknown }) {
  if (!Array.isArray(expected) || !Array.isArray(actual)) return null;
  const blobs = (keys: unknown[]) => new Set(keys.map((k) => String(k).split(' ')[1]));
  const [want, have] = [blobs(expected), blobs(actual)];
  const added = actual.map(String).filter((k) => !want.has(k.split(' ')[1]));
  const removed = expected.map(String).filter((k) => !have.has(k.split(' ')[1]));
  return (
    <ul className="key-list drift-keys">
      {added.map((k) => (
        <li key={`+${k}`} className="mono">
          + {keyLabel(k)} <span className="meta">added on the machine</span>
        </li>
      ))}
      {removed.map((k) => (
        <li key={`-${k}`} className="mono">
          − {keyLabel(k)} <span className="meta">removed on the machine</span>
        </li>
      ))}
    </ul>
  );
}

interface DriftDialogProps {
  kind: 'user' | 'account' | 'group';
  name: string;
  host: HostInfo;
  items: DriftItem[];
  /** Each publishes a newly signed document; they throw if that failed. */
  onReapply: () => Promise<void>;
  onAccept: () => Promise<void>;
  onStopManaging: () => Promise<void>;
  onClose: () => void;
}

/** FR-16: a user or group was changed on the machine by hand. The admin decides what wins. */
export function DriftDialog({
  kind,
  name,
  host,
  items,
  onReapply,
  onAccept,
  onStopManaging,
  onClose,
}: DriftDialogProps) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const gone = isGone(items);
  const replaced = onlyStopManaging(items);
  const what = kind;

  async function run(label: string, action: () => Promise<void>) {
    setBusy(label);
    setError(null);
    try {
      await action();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the change.');
      setBusy(null);
    }
  }

  return (
    <Modal title={`${name} was changed on ${host.name}`} onClose={onClose} wide>
      <div className="form">
        <p className="meta">
          {replaced
            ? `The ${what} was deleted on the machine and a new one with the same name was created by hand. The app leaves the new one alone.`
            : gone
              ? `The ${what} was deleted on the machine, outside the password manager.`
              : `These settings were changed on the machine, outside the password manager. Nothing is overwritten until you choose.`}
        </p>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Setting</th>
                <th>In the app</th>
                <th>On the machine</th>
              </tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.field}>
                  <td>{LABELS[i.field] ?? i.field}</td>
                  <td>{driftValue(i.field, i.expected)}</td>
                  <td>
                    {driftValue(i.field, i.actual)}
                    {i.field === 'ssh_keys' && <KeyChanges expected={i.expected} actual={i.actual} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <footer className="modal-footer">
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Decide later
          </button>
          <span className="spacer" />
          {(gone || replaced) && (
            <button
              type="button"
              className="btn btn-ghost"
              disabled={busy !== null}
              onClick={() => run('stop', onStopManaging)}
              title={`Remove it from the app; nothing is changed on ${host.name}`}
            >
              {busy === 'stop' ? 'Saving…' : 'Stop managing'}
            </button>
          )}
          {!gone && !replaced && (
            <button
              type="button"
              className="btn btn-ghost"
              disabled={busy !== null}
              onClick={() => run('accept', onAccept)}
              title="Update the app to match the machine"
            >
              {busy === 'accept' ? 'Saving…' : 'Keep the machine’s values'}
            </button>
          )}
          {!replaced && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy !== null}
              onClick={() => run('reapply', onReapply)}
              title={`Change ${host.name} back to the app’s settings`}
            >
              {busy === 'reapply' ? 'Saving…' : gone ? `Re-create ${what}` : 'Re-apply the app’s settings'}
            </button>
          )}
        </footer>
      </div>
    </Modal>
  );
}
