import { useState, type FormEvent } from 'react';
import type { HostInfo, HostReport } from '../lib/api';
import { copySecret } from '../lib/clipboard';
import type { AdminSigningKey } from '../lib/fleet';
import {
  GECOS_RE,
  MIN_PASSWORD_LENGTH,
  SHELLS,
  sealNewPassword,
  usernameProblem,
  type DesiredState,
  type DocUser,
} from '../lib/hostState';
import { generatePassword } from '../lib/passwordTools';
import { Icon } from './Icon';
import { Modal } from './Modal';
import { PasswordField } from './PasswordField';
import { StrengthMeter } from './StrengthMeter';
import { useToast } from './Toast';

/** A machine user's password, saved as a vault login. Returns a function that undoes the save. */
export interface MachineLogin {
  title: string;
  username: string;
  password: string;
  notes: string;
}
export type SavePassword = (login: MachineLogin) => Promise<() => Promise<void>>;

export type UserDialogMode = { kind: 'create' } | { kind: 'edit'; user: DocUser } | { kind: 'password'; user: DocUser };

interface UserDialogProps {
  mode: UserDialogMode;
  host: HostInfo;
  signingKey: AdminSigningKey;
  desired: DesiredState;
  report: HostReport | null;
  onSavePassword: SavePassword;
  /** Publishes the change; throws if that failed. */
  onSubmit: (user: DocUser) => Promise<void>;
  onClose: () => void;
}

// Ambiguous characters are left out: these passwords may be typed at a console.
const generate = () =>
  generatePassword({ length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true });

export const vaultTitle = (username: string, host: HostInfo) => `${username}@${host.name}`;

export function UserDialog({
  mode,
  host,
  signingKey,
  desired,
  report,
  onSavePassword,
  onSubmit,
  onClose,
}: UserDialogProps) {
  const notify = useToast();
  const base = mode.kind === 'create' ? null : mode.user;
  const [name, setName] = useState(base?.name ?? '');
  const [gecos, setGecos] = useState(base?.gecos ?? '');
  const [shell, setShell] = useState(base?.shell ?? '/bin/bash');
  const [createHome, setCreateHome] = useState(base?.create_home ?? true);
  const [passwordMode, setPasswordMode] = useState<'generate' | 'type'>('generate');
  const [generated, setGenerated] = useState(generate);
  const [typed, setTyped] = useState('');
  const [forceChange, setForceChange] = useState(true);
  const [saveTyped, setSaveTyped] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const needsPassword = mode.kind !== 'edit';
  const password = passwordMode === 'generate' ? generated : typed;
  // A generated password exists nowhere else, so it's always saved.
  const saveToVault = passwordMode === 'generate' || saveTyped;
  const shells: string[] = SHELLS.includes(shell as (typeof SHELLS)[number]) ? [...SHELLS] : [shell, ...SHELLS];

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const username = name.trim();
    const problem = mode.kind === 'create' ? usernameProblem(username, desired, report) : null;
    if (problem) return setError(problem);
    if (mode.kind !== 'password' && !GECOS_RE.test(gecos.trim())) {
      return setError('The full name can’t contain “:”, “,” or control characters.');
    }
    if (needsPassword && passwordMode === 'type' && [...password].length < MIN_PASSWORD_LENGTH) {
      return setError(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
    }

    setBusy(true);
    let undo: (() => Promise<void>) | null = null;
    try {
      let docPassword = base?.password ?? null;
      if (needsPassword) {
        docPassword = await sealNewPassword(host, signingKey, username, password, forceChange);
        // Saved first: if publishing fails the save is undone, but a password that reached the
        // machine is never missing from the vault.
        if (saveToVault) {
          undo = await onSavePassword({
            title: vaultTitle(username, host),
            username,
            password,
            notes: `Local user on ${host.hostname}, managed from Machines.`,
          });
        }
      }
      await onSubmit({
        name: username,
        gecos: gecos.trim(),
        shell,
        create_home: createHome,
        locked: base?.locked ?? false,
        password: docPassword,
      });
      onClose();
    } catch (err) {
      if (undo) await undo().catch(() => notify('The vault entry could not be undone.', 'error'));
      setError(err instanceof Error ? err.message : 'Could not save the changes.');
      setBusy(false);
    }
  }

  const title =
    mode.kind === 'create' ? 'New user' : mode.kind === 'edit' ? `Edit ${mode.user.name}` : `New password for ${name}`;

  return (
    <Modal title={title} onClose={onClose}>
      <form className="form" onSubmit={submit}>
        {mode.kind === 'create' && (
          <div className="field">
            <label htmlFor="user-name">Username</label>
            <input
              id="user-name"
              className="mono"
              value={name}
              onChange={(e) => setName(e.target.value.toLowerCase())}
              placeholder="alice"
              maxLength={32}
              autoFocus
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
            />
          </div>
        )}

        {mode.kind !== 'password' && (
          <>
            <div className="field">
              <label htmlFor="user-gecos">Full name</label>
              <input
                id="user-gecos"
                value={gecos}
                onChange={(e) => setGecos(e.target.value)}
                placeholder="Alice Doe"
                maxLength={128}
                autoFocus={mode.kind === 'edit'}
                autoComplete="off"
              />
            </div>
            <div className="field">
              <label htmlFor="user-shell">Login shell</label>
              <select id="user-shell" className="select" value={shell} onChange={(e) => setShell(e.target.value)}>
                {shells.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
          </>
        )}

        {mode.kind === 'create' && (
          <label className="checkbox">
            <input type="checkbox" checked={createHome} onChange={(e) => setCreateHome(e.target.checked)} />
            <span>Create a home directory (/home/{name.trim() || 'username'})</span>
          </label>
        )}

        {needsPassword && (
          <div className="field">
            <div className="segmented" role="tablist" aria-label="Password">
              <button
                type="button"
                role="tab"
                aria-selected={passwordMode === 'generate'}
                className={passwordMode === 'generate' ? 'active' : ''}
                onClick={() => setPasswordMode('generate')}
              >
                Generate
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={passwordMode === 'type'}
                className={passwordMode === 'type' ? 'active' : ''}
                onClick={() => setPasswordMode('type')}
              >
                Type my own
              </button>
            </div>
            {passwordMode === 'generate' ? (
              <div className="input-group">
                <input aria-label="Generated password" className="mono" value={generated} readOnly spellCheck={false} />
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setGenerated(generate())}
                  aria-label="Generate another"
                  title="Generate another"
                >
                  <Icon name="refresh" />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() =>
                    copySecret(generated).then(
                      () => notify('Password copied.'),
                      () => notify('The browser blocked clipboard access.', 'error'),
                    )
                  }
                  aria-label="Copy password"
                  title="Copy"
                >
                  <Icon name="copy" />
                </button>
              </div>
            ) : (
              <>
                <PasswordField
                  id="user-password"
                  value={typed}
                  onChange={setTyped}
                  autoComplete="new-password"
                  placeholder={`At least ${MIN_PASSWORD_LENGTH} characters`}
                  autoFocus
                />
                <StrengthMeter password={typed} />
              </>
            )}
            <p className="meta spaced-above">
              {passwordMode === 'generate'
                ? `Saved in your vault as “${vaultTitle(name.trim() || 'username', host)}”.`
                : 'Only a hash of it is sent, encrypted so that only this machine can read it.'}
            </p>
          </div>
        )}

        {needsPassword && (
          <label className="checkbox">
            <input type="checkbox" checked={forceChange} onChange={(e) => setForceChange(e.target.checked)} />
            <span>Must choose a new password at next login</span>
          </label>
        )}
        {needsPassword && passwordMode === 'type' && (
          <label className="checkbox">
            <input type="checkbox" checked={saveTyped} onChange={(e) => setSaveTyped(e.target.checked)} />
            <span>Save it in my vault as “{vaultTitle(name.trim() || 'username', host)}”</span>
          </label>
        )}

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
            {busy ? 'Saving…' : mode.kind === 'create' ? 'Create user' : mode.kind === 'edit' ? 'Save' : 'Set password'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

interface DeleteUserDialogProps {
  user: DocUser;
  host: HostInfo;
  onSubmit: (removeHome: boolean, killSessions: boolean) => Promise<void>;
  onClose: () => void;
}

export function DeleteUserDialog({ user, host, onSubmit, onClose }: DeleteUserDialogProps) {
  const [removeHome, setRemoveHome] = useState(false); // decision Q4: keep it by default
  const [killSessions, setKillSessions] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSubmit(removeHome, killSessions);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the user.');
      setBusy(false);
    }
  }

  return (
    <Modal title={`Delete ${user.name}?`} onClose={onClose}>
      <form className="form" onSubmit={submit}>
        <p className="meta">
          The account is removed from {host.name}. Its vault entry stays, in case you need the password for its files.
        </p>
        <label className="checkbox">
          <input type="checkbox" checked={removeHome} onChange={(e) => setRemoveHome(e.target.checked)} />
          <span>Also delete their home directory and mail (can’t be undone)</span>
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={killSessions} onChange={(e) => setKillSessions(e.target.checked)} />
          <span>If they’re logged in, end their sessions and stop their processes</span>
        </label>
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
            {busy ? 'Deleting…' : 'Delete user'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
