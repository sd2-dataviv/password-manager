import { useState, type FormEvent } from 'react';
import type { HostInfo, HostReport } from '../lib/api';
import { groupNameProblem, type DesiredState, type DocGroup } from '../lib/hostState';
import { Modal } from './Modal';

const GID_MIN = 1000;
const GID_MAX = 59_999;

interface GroupDialogProps {
  host: HostInfo;
  desired: DesiredState;
  report: HostReport | null;
  /** Publishes the change; throws if that failed. */
  onSubmit: (group: DocGroup) => Promise<void>;
  onClose: () => void;
}

/** FR-9: a group the app creates on the machine, for its users to share. */
export function GroupDialog({ host, desired, report, onSubmit, onClose }: GroupDialogProps) {
  const [name, setName] = useState('');
  const [gid, setGid] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const groupName = name.trim();
    const problem = groupNameProblem(groupName, desired, report);
    if (problem) return setError(problem);
    const number = gid.trim() ? Number(gid) : null;
    if (number !== null && !(Number.isInteger(number) && number >= GID_MIN && number <= GID_MAX)) {
      return setError(`The group ID must be between ${GID_MIN} and ${GID_MAX}, or empty to pick the next free one.`);
    }
    if (number !== null && report?.inventory.groups?.some((g) => g.gid === number)) {
      return setError(`Group ID ${number} is already used on ${host.name}.`);
    }
    setBusy(true);
    try {
      await onSubmit({ name: groupName, gid: number, reapply: null });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the group.');
      setBusy(false);
    }
  }

  return (
    <Modal title="New group" onClose={onClose}>
      <form className="form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="group-name">Group name</label>
          <input
            id="group-name"
            className="mono"
            value={name}
            onChange={(e) => setName(e.target.value.toLowerCase())}
            placeholder="deploy"
            maxLength={32}
            autoFocus
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
          />
        </div>
        <div className="field">
          <label htmlFor="group-gid">Group ID (optional)</label>
          <input
            id="group-gid"
            inputMode="numeric"
            value={gid}
            onChange={(e) => setGid(e.target.value.replace(/\D/g, ''))}
            placeholder="Next free one"
            maxLength={5}
          />
        </div>
        <p className="meta">
          Created on {host.name}, then users can be added to it from their settings. Set the ID when files are shared
          between machines and the group must have the same number on each.
        </p>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <footer className="modal-footer">
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving…' : 'Create group'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

interface DeleteGroupDialogProps {
  group: Pick<DocGroup, 'name'>;
  members: string[];
  host: HostInfo;
  /** What happens to what the group gave access to. */
  aftermath?: string;
  onSubmit: () => Promise<void>;
  onClose: () => void;
}

export function DeleteGroupDialog({
  group,
  members,
  host,
  aftermath = 'Files owned by the group keep its number.',
  onSubmit,
  onClose,
}: DeleteGroupDialogProps) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSubmit();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the group.');
      setBusy(false);
    }
  }

  return (
    <Modal title={`Delete group ${group.name}?`} onClose={onClose}>
      <form className="form" onSubmit={submit}>
        <p className="meta">
          The group is removed from {host.name}
          {members.length ? `, and ${members.join(', ')} ${members.length === 1 ? 'loses' : 'lose'} access to it` : ''}.
          {aftermath}
        </p>
        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}
        <footer className="modal-footer">
          <span className="spacer" />
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-danger" disabled={busy}>
            {busy ? 'Deleting…' : 'Delete group'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
