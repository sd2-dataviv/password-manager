import { useState, type FormEvent } from 'react';
import type { LoginFields, VaultEntry } from '../lib/vault';
import { Icon } from './Icon';
import { Modal } from './Modal';
import { PasswordField } from './PasswordField';
import { PasswordGenerator } from './PasswordGenerator';
import { StrengthMeter } from './StrengthMeter';

interface EntryDialogProps {
  entry: VaultEntry | null;
  onSave: (fields: LoginFields) => Promise<void>;
  onDelete: () => Promise<void>;
  onCopy: (text: string, label: string) => void;
  onClose: () => void;
}

const EMPTY: LoginFields = { title: '', username: '', password: '', url: '', notes: '', favorite: false };

const formatDate = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });

export function EntryDialog({ entry, onSave, onDelete, onCopy, onClose }: EntryDialogProps) {
  const [fields, setFields] = useState<LoginFields>(() =>
    entry
      ? {
          title: entry.title,
          username: entry.username,
          password: entry.password,
          url: entry.url,
          notes: entry.notes,
          favorite: entry.favorite,
        }
      : EMPTY,
  );
  const [revealed, setRevealed] = useState(false);
  const [showGenerator, setShowGenerator] = useState(!entry);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const set = <K extends keyof LoginFields>(key: K, value: LoginFields[K]) =>
    setFields((prev) => ({ ...prev, [key]: value }));

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Something went wrong.');
      setBusy(false);
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const title = fields.title.trim();
    if (!title) return setError('Give this login a name.');
    void run(() =>
      onSave({ ...fields, title, username: fields.username.trim(), url: fields.url.trim(), notes: fields.notes }),
    );
  }

  return (
    <Modal title={entry ? 'Edit login' : 'New login'} onClose={onClose} wide>
      <form onSubmit={onSubmit} className="form">
        <div className="field-row">
          <div className="field grow">
            <label htmlFor="entry-title">Name</label>
            <input
              id="entry-title"
              value={fields.title}
              onChange={(e) => set('title', e.target.value)}
              placeholder="e.g. GitHub"
              maxLength={200}
              autoFocus
              autoComplete="off"
            />
          </div>
          <button
            type="button"
            className={`icon-btn fav-toggle${fields.favorite ? ' active' : ''}`}
            onClick={() => set('favorite', !fields.favorite)}
            aria-pressed={fields.favorite}
            aria-label={fields.favorite ? 'Remove from favorites' : 'Add to favorites'}
            title="Favorite"
          >
            <Icon name="star" />
          </button>
        </div>

        <div className="field">
          <label htmlFor="entry-username">Username or email</label>
          <div className="input-group">
            <input
              id="entry-username"
              value={fields.username}
              onChange={(e) => set('username', e.target.value)}
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
            />
            <button
              type="button"
              className="icon-btn"
              disabled={!fields.username}
              onClick={() => onCopy(fields.username, 'Username')}
              aria-label="Copy username"
              title="Copy"
            >
              <Icon name="copy" />
            </button>
          </div>
        </div>

        <div className="field">
          <div className="label-row">
            <label htmlFor="entry-password">Password</label>
            <button type="button" className="link-btn" onClick={() => setShowGenerator((v) => !v)}>
              <Icon name="wand" /> {showGenerator ? 'Hide generator' : 'Generate'}
            </button>
          </div>
          <PasswordField
            id="entry-password"
            value={fields.password}
            onChange={(v) => set('password', v)}
            autoComplete="new-password"
            revealed={revealed}
            onRevealedChange={setRevealed}
            actions={
              <button
                type="button"
                className="icon-btn"
                disabled={!fields.password}
                onClick={() => onCopy(fields.password, 'Password')}
                aria-label="Copy password"
                title="Copy"
              >
                <Icon name="copy" />
              </button>
            }
          />
          <StrengthMeter password={fields.password} />
          {showGenerator && (
            <PasswordGenerator
              onGenerate={(pw) => {
                set('password', pw);
                setRevealed(true);
              }}
            />
          )}
        </div>

        <div className="field">
          <label htmlFor="entry-url">Website</label>
          <input
            id="entry-url"
            value={fields.url}
            onChange={(e) => set('url', e.target.value)}
            placeholder="https://example.com"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            maxLength={2048}
          />
        </div>

        <div className="field">
          <label htmlFor="entry-notes">Notes</label>
          <textarea
            id="entry-notes"
            rows={3}
            value={fields.notes}
            onChange={(e) => set('notes', e.target.value)}
            maxLength={20000}
          />
        </div>

        {entry && (
          <p className="meta">
            Created {formatDate(entry.createdAt)} · Password changed {formatDate(entry.passwordChangedAt)}
          </p>
        )}

        {error && (
          <p className="form-error" role="alert">
            {error}
          </p>
        )}

        {confirmingDelete ? (
          <div className="confirm-bar" role="alertdialog" aria-label="Confirm delete">
            <span>Delete “{entry?.title}” permanently?</span>
            <div className="actions">
              <button type="button" className="btn btn-ghost" onClick={() => setConfirmingDelete(false)} disabled={busy}>
                Keep
              </button>
              <button type="button" className="btn btn-danger" onClick={() => void run(onDelete)} disabled={busy}>
                Delete
              </button>
            </div>
          </div>
        ) : (
          <footer className="modal-footer">
            {entry && (
              <button
                type="button"
                className="btn btn-ghost btn-danger-text"
                onClick={() => setConfirmingDelete(true)}
                disabled={busy}
              >
                <Icon name="trash" /> Delete
              </button>
            )}
            <span className="spacer" />
            <button type="button" className="btn btn-ghost" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Encrypting…' : 'Save'}
            </button>
          </footer>
        )}
      </form>
    </Modal>
  );
}
