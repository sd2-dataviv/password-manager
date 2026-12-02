import { useEffect, useState, type FormEvent } from 'react';
import type { AdminUser, HostInfo, WindowsInventory } from '../lib/api';
import { machineRef } from '../lib/assign';
import { copySecret } from '../lib/clipboard';
import type { AdminSigningKey } from '../lib/fleet';
import { MIN_PASSWORD_LENGTH } from '../lib/hostState';
import { generatePassword } from '../lib/passwordTools';
import {
  sealWindowsPassword,
  WIN_TEXT_RE,
  windowsGroupOptions,
  windowsGroupUsable,
  windowsPasswordProblem,
  windowsUsernameProblem,
  type WindowsDesiredState,
  type WinDocUser,
} from '../lib/windowsState';
import { useAssigner } from './AssignContext';
import { Icon } from './Icon';
import { Modal } from './Modal';
import { PasswordField } from './PasswordField';
import { StrengthMeter } from './StrengthMeter';
import { useToast } from './Toast';
import { vaultTitle, type SavePassword } from './UserDialog';

export type WindowsUserDialogMode =
  | { kind: 'create' }
  | { kind: 'edit'; user: WinDocUser }
  | { kind: 'password'; user: WinDocUser }
  /** Take over an existing account; `user` describes it as it is now (W-13). */
  | { kind: 'adopt'; user: WinDocUser };

interface WindowsUserDialogProps {
  mode: WindowsUserDialogMode;
  host: HostInfo;
  signingKey: AdminSigningKey;
  desired: WindowsDesiredState;
  inventory: WindowsInventory | null;
  onSavePassword: SavePassword;
  /** Publishes the change; throws if that failed. */
  onSubmit: (user: WinDocUser) => Promise<void>;
  onClose: () => void;
}

// Every character type, so the machine's complexity rule always accepts it; no look-alikes, as it
// may be typed at the sign-in screen.
const generate = () =>
  generatePassword({ length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true });

const NEW_USER: Omit<WinDocUser, 'name'> = {
  full_name: '',
  description: '',
  adopted: false,
  disabled: false,
  admin: false,
  groups: [],
  expires: null,
  password_never_expires: false,
  password: null,
  reapply: null,
};

/** Create a Windows account, change its settings, or give it a new password (milestone W2). */
export function WindowsUserDialog({
  mode,
  host,
  signingKey,
  desired,
  inventory,
  onSavePassword,
  onSubmit,
  onClose,
}: WindowsUserDialogProps) {
  const notify = useToast();
  const base = mode.kind === 'create' ? null : mode.user;
  const start = base ?? { name: '', ...NEW_USER };
  const [name, setName] = useState(start.name);
  const [fullName, setFullName] = useState(start.full_name);
  const [description, setDescription] = useState(start.description);
  const [admin, setAdmin] = useState(start.admin);
  const [groups, setGroups] = useState<string[]>(start.groups);
  // On new accounts, Remote Desktop Users is ticked when the machine allows it (decision W-Q3).
  const [defaultsApplied, setDefaultsApplied] = useState(mode.kind !== 'create');
  const [expires, setExpires] = useState(start.expires ?? '');
  const [neverExpires, setNeverExpires] = useState(start.password_never_expires);
  const [passwordMode, setPasswordMode] = useState<'keep' | 'generate' | 'type'>(
    mode.kind === 'adopt' ? 'keep' : 'generate',
  );
  const [generated, setGenerated] = useState(generate);
  const [typed, setTyped] = useState('');
  const [forceChange, setForceChange] = useState(!start.password_never_expires);
  const [saveTyped, setSaveTyped] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const assigner = useAssigner();
  const [people, setPeople] = useState<AdminUser[]>([]);
  const [holder, setHolder] = useState<string | null>(null);
  const [assignee, setAssignee] = useState('');

  const asksPassword = mode.kind !== 'edit';
  // Adopting can keep the password the account already has.
  const needsPassword = asksPassword && passwordMode !== 'keep';
  const showSettings = mode.kind !== 'password';
  const password = passwordMode === 'generate' ? generated : typed;
  const saveToVault = passwordMode === 'generate' || saveTyped;
  const policyMin = inventory?.policy.min_length ?? 0;
  const minLength = Math.max(MIN_PASSWORD_LENGTH, policyMin);
  const options = windowsGroupOptions(desired, inventory);
  const groupChoices = [...new Set([...options, ...groups])];
  const today = new Date().toISOString().slice(0, 10);

  useEffect(() => {
    if (defaultsApplied || !inventory) return;
    const rdu = options.find((g) => g.toLowerCase() === 'remote desktop users');
    if (rdu && inventory.remote_desktop && windowsGroupUsable(rdu, desired, inventory)) setGroups([rdu]);
    setDefaultsApplied(true);
  }, [defaultsApplied, inventory, options, desired]);

  useEffect(() => {
    if (!assigner || !asksPassword) return;
    let live = true;
    assigner.users().then(
      (u) => live && setPeople(u),
      () => {},
    );
    if (base) {
      assigner.holders(machineRef(host.id, base.name)).then(
        (copies) => {
          if (!live || !copies.length) return;
          setHolder(copies[0].user_id);
          setAssignee(copies[0].user_id);
        },
        () => {},
      );
    }
    return () => {
      live = false;
    };
  }, [assigner, asksPassword, base, host.id]);

  function toggleGroup(group: string, on: boolean) {
    setGroups((current) => (on ? [...current, group] : current.filter((g) => g !== group)));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const username = name.trim();
    if (mode.kind === 'create') {
      const problem = windowsUsernameProblem(username, desired, inventory);
      if (problem) return setError(problem);
    }
    if (showSettings) {
      if (!WIN_TEXT_RE.test(fullName.trim()) || !WIN_TEXT_RE.test(description.trim())) {
        return setError('The full name and description can’t contain control characters (up to 256 characters).');
      }
      if (expires && !/^\d{4}-\d\d-\d\d$/.test(expires)) return setError('Enter the expiry date as YYYY-MM-DD.');
    }
    if (needsPassword) {
      const problem =
        passwordMode === 'type'
          ? windowsPasswordProblem(password, username, minLength)
          : windowsPasswordProblem(password, username, 1);
      if (problem) return setError(problem);
    }
    const mustChange = needsPassword && forceChange && !neverExpires;

    setBusy(true);
    let undo: (() => Promise<void>) | null = null;
    try {
      let docPassword = base?.password ?? null;
      if (needsPassword) {
        docPassword = await sealWindowsPassword(host, signingKey, username, password, mustChange);
        // Saved first: if publishing fails the save is undone, but a password that reached the
        // machine is never missing from the vault.
        if (saveToVault) {
          undo = await onSavePassword({
            title: vaultTitle(username, host),
            username,
            password,
            notes: `Local Windows account on ${host.hostname}, managed from Machines.`,
          });
        }
      }
      // A password still waiting for its first change can't also be set never to expire.
      if (!needsPassword && docPassword?.force_change && neverExpires) {
        docPassword = { ...docPassword, force_change: false };
      }
      await onSubmit({
        ...start,
        name: username,
        full_name: showSettings ? fullName.trim() : start.full_name,
        description: showSettings ? description.trim() : start.description,
        admin: showSettings ? admin : start.admin,
        groups: showSettings ? [...new Set(groups)].sort((a, b) => a.localeCompare(b)) : start.groups,
        expires: showSettings ? expires || null : start.expires,
        password_never_expires: neverExpires,
        password: docPassword,
      });
      if (assigner && needsPassword && (assignee || holder)) {
        const ref = machineRef(host.id, username);
        const login = {
          title: vaultTitle(username, host),
          username,
          password,
          notes: `Your account on ${host.hostname}.`,
        };
        const who = people.find((p) => p.id === (assignee || holder))?.email ?? 'the user';
        try {
          if (assignee) await assigner.give(ref, login, assignee);
          else await assigner.revoke(ref);
        } catch (err) {
          const why = err instanceof Error ? err.message : 'unknown error';
          notify(`The password was set, but updating ${who}’s copy failed: ${why}`, 'error');
        }
      }
      onClose();
    } catch (err) {
      if (undo) await undo().catch(() => notify('The vault entry could not be undone.', 'error'));
      setError(err instanceof Error ? err.message : 'Could not save the changes.');
      setBusy(false);
    }
  }

  const title =
    mode.kind === 'create'
      ? 'New account'
      : mode.kind === 'edit'
        ? `Edit ${start.name}`
        : mode.kind === 'adopt'
          ? `Adopt ${start.name}`
          : `New password for ${name}`;

  return (
    <Modal title={title} onClose={onClose} wide={showSettings}>
      <form className="form" onSubmit={submit}>
        {mode.kind === 'adopt' && (
          <p className="notice">
            From now on the password manager manages {start.name} on {host.name}. Its current settings and groups are
            filled in below; whatever you change here is applied. Its files and profile are not touched.
          </p>
        )}
        {mode.kind === 'create' && (
          <div className="field">
            <label htmlFor="win-user-name">Account name</label>
            <input
              id="win-user-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="priya"
              maxLength={20}
              autoFocus
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="off"
            />
          </div>
        )}

        {showSettings && (
          <>
            <div className="field-grid">
              <div className="field">
                <label htmlFor="win-user-full-name">Full name</label>
                <input
                  id="win-user-full-name"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Priya Shah"
                  maxLength={256}
                  autoFocus={mode.kind === 'edit'}
                  autoComplete="off"
                />
              </div>
              <div className="field">
                <label htmlFor="win-user-description">Description</label>
                <input
                  id="win-user-description"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Front desk"
                  maxLength={256}
                  autoComplete="off"
                />
              </div>
            </div>

            <fieldset className="form-section">
              <legend>Access</legend>
              <label className="checkbox">
                <input type="checkbox" checked={admin} onChange={(e) => setAdmin(e.target.checked)} />
                <span>Administrator: full control of this computer</span>
              </label>
              <div className="field">
                <span className="field-label">Groups</span>
                {groupChoices.length === 0 ? (
                  <p className="meta">
                    This machine allows no other groups. Create one below, or add it to allowed_groups in
                    C:\ProgramData\pm-agent\agent.conf.
                  </p>
                ) : (
                  <div className="chip-row">
                    {groupChoices.map((g) => {
                      const usable = windowsGroupUsable(g, desired, inventory);
                      const checked = groups.includes(g);
                      return (
                        <label
                          key={g}
                          className="chip-toggle"
                          title={
                            usable
                              ? desired.groups.some((x) => x.name === g)
                                ? 'Created by the password manager'
                                : undefined
                              : options.includes(g)
                                ? 'This group does not exist on the machine'
                                : 'Not allowed by agent.conf on this machine'
                          }
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!usable && !checked}
                            onChange={(e) => toggleGroup(g, e.target.checked)}
                          />
                          <span className={usable ? undefined : 'chip-unavailable'}>{g}</span>
                        </label>
                      );
                    })}
                  </div>
                )}
                {inventory && !inventory.remote_desktop && (
                  <p className="meta">This is a Home edition: nobody can sign in to it with Remote Desktop.</p>
                )}
              </div>
              <div className="field-grid">
                <div className="field">
                  <label htmlFor="win-user-expires">Account expires</label>
                  <input
                    id="win-user-expires"
                    type="date"
                    value={expires}
                    onChange={(e) => setExpires(e.target.value)}
                    min="2000-01-01"
                    max="2099-12-31"
                  />
                </div>
              </div>
              <p className="meta">
                {expires && expires <= today
                  ? 'The expiry date has passed: the account won’t be able to sign in.'
                  : expires
                    ? `The account can’t sign in from ${expires} on. Leave empty for never.`
                    : 'Leave empty for an account that never expires.'}
              </p>
              <label className="checkbox">
                <input type="checkbox" checked={neverExpires} onChange={(e) => setNeverExpires(e.target.checked)} />
                <span>
                  Password never expires
                  {inventory?.policy.max_age_days ? ` (otherwise after ${inventory.policy.max_age_days} days)` : ''}
                </span>
              </label>
            </fieldset>
          </>
        )}

        {asksPassword && (
          <div className="field">
            <div className="segmented" role="tablist" aria-label="Password">
              {mode.kind === 'adopt' && (
                <button
                  type="button"
                  role="tab"
                  aria-selected={passwordMode === 'keep'}
                  className={passwordMode === 'keep' ? 'active' : ''}
                  onClick={() => setPasswordMode('keep')}
                >
                  Keep current password
                </button>
              )}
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
            {passwordMode === 'keep' ? (
              <p className="meta">The password stays as it is on the machine. You can set a new one later.</p>
            ) : passwordMode === 'generate' ? (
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
                  id="win-user-password"
                  value={typed}
                  onChange={setTyped}
                  autoComplete="new-password"
                  placeholder={`At least ${minLength} characters`}
                  autoFocus
                />
                <StrengthMeter password={typed} />
              </>
            )}
            <p className="meta spaced-above" hidden={passwordMode === 'keep'}>
              {passwordMode === 'generate'
                ? `Saved in your vault as “${vaultTitle(name.trim() || 'account', host)}”.`
                : 'It is encrypted so that only this machine can read it.'}
              {policyMin > 0 && ` This machine requires at least ${policyMin} characters.`}
            </p>
          </div>
        )}

        {needsPassword && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={forceChange && !neverExpires}
              disabled={neverExpires}
              onChange={(e) => setForceChange(e.target.checked)}
            />
            <span>
              Must choose a new password at next sign-in
              {neverExpires && ' (not possible while the password never expires)'}
            </span>
          </label>
        )}
        {needsPassword && passwordMode === 'type' && (
          <label className="checkbox">
            <input type="checkbox" checked={saveTyped} onChange={(e) => setSaveTyped(e.target.checked)} />
            <span>Save it in my vault as “{vaultTitle(name.trim() || 'account', host)}”</span>
          </label>
        )}
        {needsPassword && assigner && people.length > 0 && (
          <div className="field">
            <label htmlFor="win-user-assignee">Give this password to</label>
            <select id="win-user-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)}>
              <option value="">Nobody</option>
              {people.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.email}
                </option>
              ))}
            </select>
            <p className="meta">
              It appears in their vault, read-only, and is replaced whenever you set a new password here.
            </p>
          </div>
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
            {busy
              ? 'Saving…'
              : mode.kind === 'create'
                ? 'Create account'
                : mode.kind === 'adopt'
                  ? 'Adopt account'
                  : mode.kind === 'edit'
                    ? 'Save'
                    : 'Set password'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

interface DeleteWindowsUserDialogProps {
  user: WinDocUser;
  host: HostInfo;
  onSubmit: (removeProfile: boolean, signOut: boolean) => Promise<void>;
  onClose: () => void;
}

export function DeleteWindowsUserDialog({ user, host, onSubmit, onClose }: DeleteWindowsUserDialogProps) {
  const [removeProfile, setRemoveProfile] = useState(false); // keep it by default, as on Ubuntu
  const [signOut, setSignOut] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSubmit(removeProfile, signOut);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the account.');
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
          <input type="checkbox" checked={removeProfile} onChange={(e) => setRemoveProfile(e.target.checked)} />
          <span>Also delete its profile: C:\Users\{user.name}, with its documents and settings (can’t be undone)</span>
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={signOut} onChange={(e) => setSignOut(e.target.checked)} />
          <span>If it’s signed in, sign it out first (unsaved work is lost). Otherwise the deletion waits.</span>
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
            {busy ? 'Deleting…' : 'Delete account'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

interface WindowsGroupDialogProps {
  host: HostInfo;
  problem: (name: string) => string | null;
  onSubmit: (name: string) => Promise<void>;
  onClose: () => void;
}

export function WindowsGroupDialog({ host, problem, onSubmit, onClose }: WindowsGroupDialogProps) {
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    const why = problem(trimmed);
    if (why) return setError(why);
    setBusy(true);
    setError(null);
    try {
      await onSubmit(trimmed);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the group.');
      setBusy(false);
    }
  }

  return (
    <Modal title="New group" onClose={onClose}>
      <form className="form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="win-group-name">Group name</label>
          <input
            id="win-group-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="finance"
            maxLength={64}
            autoFocus
            autoComplete="off"
            spellCheck={false}
          />
          <p className="meta">
            A local group on {host.name}, for giving accounts access to shared folders. Accounts managed here can then
            be added to it.
          </p>
        </div>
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
            {busy ? 'Creating…' : 'Create group'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
