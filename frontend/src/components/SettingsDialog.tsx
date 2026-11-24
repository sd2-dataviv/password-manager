import { useState, type FormEvent } from 'react';
import type { Account, VaultApi } from '../lib/api';
import { changeMasterPassword, MIN_MASTER_PASSWORD_LENGTH } from '../lib/session';
import { Modal } from './Modal';
import { PasswordField } from './PasswordField';
import { StrengthMeter } from './StrengthMeter';

interface SettingsDialogProps {
  api: VaultApi;
  account: Account;
  idleTimeoutMs: number;
  onAccountChange: (account: Account) => void;
  onDone: (message: string) => void;
  onClose: () => void;
}

export function SettingsDialog({ api, account, idleTimeoutMs, onAccountChange, onDone, onClose }: SettingsDialogProps) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (next.length < MIN_MASTER_PASSWORD_LENGTH) {
      return setError(`New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`);
    }
    if (next !== confirm) return setError('New master passwords do not match.');
    if (next === current) return setError('New master password must be different from the current one.');

    setBusy(true);
    try {
      const updated = await changeMasterPassword(api, account, current, next);
      onAccountChange(updated);
      onDone('Master password changed. Other devices were signed out.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not change master password.');
      setBusy(false);
    }
  }

  return (
    <Modal title="Settings" onClose={onClose}>
      <section className="settings-section">
        <h3>Account</h3>
        <dl className="kv">
          <dt>Email</dt>
          <dd>{account.email}</dd>
          <dt>Auto-lock</dt>
          <dd>After {Math.round(idleTimeoutMs / 60000)} minutes of inactivity</dd>
          <dt>Key derivation</dt>
          <dd>PBKDF2-SHA256, {account.kdf_iterations.toLocaleString()} iterations</dd>
        </dl>
      </section>

      <section className="settings-section">
        <h3>Change master password</h3>
        <form onSubmit={onSubmit} className="form">
          <div className="field">
            <label htmlFor="cur-password">Current master password</label>
            <PasswordField
              id="cur-password"
              value={current}
              onChange={setCurrent}
              autoComplete="current-password"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="new-password">New master password</label>
            <PasswordField id="new-password" value={next} onChange={setNext} autoComplete="new-password" required />
            <StrengthMeter password={next} />
          </div>
          <div className="field">
            <label htmlFor="confirm-password">Confirm new master password</label>
            <PasswordField
              id="confirm-password"
              value={confirm}
              onChange={setConfirm}
              autoComplete="new-password"
              required
            />
          </div>
          {error && (
            <p className="form-error" role="alert">
              {error}
            </p>
          )}
          <footer className="modal-footer">
            <span className="spacer" />
            <button type="button" className="btn btn-ghost" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Re-encrypting…' : 'Change password'}
            </button>
          </footer>
        </form>
      </section>
    </Modal>
  );
}
