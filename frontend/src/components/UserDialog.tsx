import { useEffect, useMemo, useState, type FormEvent } from 'react';
import type { AdminUser, HostInfo, HostReport } from '../lib/api';
import { machineRef } from '../lib/assign';
import { copySecret } from '../lib/clipboard';
import type { AdminSigningKey } from '../lib/fleet';
import {
  GECOS_RE,
  MIN_PASSWORD_LENGTH,
  NO_ACCESS,
  SHELLS,
  sealNewPassword,
  usernameProblem,
  type DesiredState,
  type DocUser,
} from '../lib/hostState';
import { generatePassword } from '../lib/passwordTools';
import { keyFingerprint, keyTypeLabel, MAX_KEYS, parseKeyList } from '../lib/sshkeys';
import { useAssigner } from './AssignContext';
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

export type UserDialogMode =
  | { kind: 'create' }
  | { kind: 'edit'; user: DocUser }
  | { kind: 'password'; user: DocUser }
  /** Take over an existing machine user; `user` describes it as it is now (FR-14). */
  | { kind: 'adopt'; user: DocUser };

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

const MAX_AGE_DAYS = 99_999;
const DAYS_RE = /^\d{1,5}$/;

/** "" for null, so the number inputs can be left empty. */
const daysText = (value: number | null) => (value === null ? '' : String(value));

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
  const [passwordMode, setPasswordMode] = useState<'keep' | 'generate' | 'type'>(
    mode.kind === 'adopt' ? 'keep' : 'generate',
  );
  const [generated, setGenerated] = useState(generate);
  const [typed, setTyped] = useState('');
  const [forceChange, setForceChange] = useState(true);
  const [saveTyped, setSaveTyped] = useState(true);
  const access = base ?? NO_ACCESS;
  const [sudo, setSudo] = useState(access.sudo);
  const [groups, setGroups] = useState<string[]>(access.groups);
  const [keysText, setKeysText] = useState(access.ssh_keys.join('\n'));
  const [expires, setExpires] = useState(access.expires ?? '');
  const [maxDays, setMaxDays] = useState(daysText(access.max_days));
  const [warnDays, setWarnDays] = useState(daysText(access.warn_days));
  const [fingerprints, setFingerprints] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Platform admins can give the password to a platform user, read-only (and keep it current).
  const assigner = useAssigner();
  const [people, setPeople] = useState<AdminUser[]>([]);
  const [holder, setHolder] = useState<string | null>(null);
  const [assignee, setAssignee] = useState('');

  const asksPassword = mode.kind !== 'edit';
  // Adopting can keep the password the user already has.
  const needsPassword = asksPassword && passwordMode !== 'keep';
  const showAccess = mode.kind !== 'password';
  const password = passwordMode === 'generate' ? generated : typed;
  // A generated password exists nowhere else, so it's always saved.
  const saveToVault = passwordMode === 'generate' || saveTyped;

  // What this machine's agent.conf allows. Agents before 0.3 don't say, so only the defaults are offered.
  const limits = report?.inventory.limits ?? null;
  const onMachine = new Set((report?.inventory.groups ?? []).map((g) => g.name));
  const managedGroups = desired.groups.map((g) => g.name);
  const allowed = new Set(limits?.groups ?? []);
  // The app's own groups are created before users are changed, so they can be picked straight away.
  const groupUsable = (g: string) => managedGroups.includes(g) || (allowed.has(g) && onMachine.has(g));
  const groupOptions = [
    ...new Set([...(limits?.groups ?? []).filter((g) => g !== 'sudo'), ...managedGroups, ...groups]),
  ];
  const sudoUsable = allowed.has('sudo') && onMachine.has('sudo');

  const installed: string[] = limits?.shells.length ? limits.shells : [...SHELLS];
  const shells = installed.includes(shell) ? installed : [shell, ...installed];

  const keyCheck = useMemo(() => parseKeyList(keysText), [keysText]);
  useEffect(() => {
    let live = true;
    Promise.all(keyCheck.keys.map((k) => keyFingerprint(k.blob))).then((f) => live && setFingerprints(f));
    return () => {
      live = false;
    };
  }, [keyCheck]);

  const today = new Date().toISOString().slice(0, 10);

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

  /** The access settings as they go in the document, or an error message. */
  function accessSettings(): Pick<DocUser, keyof typeof NO_ACCESS> | string {
    if (!showAccess) return access;
    if (keyCheck.errors.length) return `Fix the SSH keys first. ${keyCheck.errors[0]}`;
    if (expires && !/^\d{4}-\d\d-\d\d$/.test(expires)) return 'Enter the expiry date as YYYY-MM-DD.';
    const max = maxDays.trim();
    const warn = warnDays.trim();
    if (max && (!DAYS_RE.test(max) || Number(max) < 1 || Number(max) > MAX_AGE_DAYS)) {
      return `Password expiry must be between 1 and ${MAX_AGE_DAYS} days, or empty for never.`;
    }
    if (warn && (!DAYS_RE.test(warn) || Number(warn) > MAX_AGE_DAYS)) {
      return `The warning must be between 0 and ${MAX_AGE_DAYS} days, or empty for the default.`;
    }
    return {
      sudo,
      groups: [...new Set(groups)].filter((g) => g !== 'sudo').sort(),
      ssh_keys: keyCheck.keys.map((k) => k.line),
      expires: expires || null,
      max_days: max ? Number(max) : null,
      warn_days: max && warn ? Number(warn) : null,
      adopted: base?.adopted ?? false,
      reapply: base?.reapply ?? null,
    };
  }

  // Keys on the machine that were added there by hand (agent 0.4+ reports them).
  const local = report?.inventory.users.find((u) => u.name === name);
  const managedBlobs = new Set(keyCheck.keys.map((k) => k.line.split(' ')[1]));
  const handKeys =
    mode.kind === 'edit' ? (local?.ssh_keys ?? []).filter((k) => !managedBlobs.has(k.split(' ')[1])) : [];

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
    const settings = accessSettings();
    if (typeof settings === 'string') return setError(settings);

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
        ...settings,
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
      ? 'New user'
      : mode.kind === 'edit'
        ? `Edit ${mode.user.name}`
        : mode.kind === 'adopt'
          ? `Adopt ${mode.user.name}`
          : `New password for ${name}`;

  return (
    <Modal title={title} onClose={onClose} wide={showAccess}>
      <form className="form" onSubmit={submit}>
        {mode.kind === 'adopt' && (
          <p className="notice">
            From now on the password manager manages {name} on {host.name}. Their current settings, groups and SSH keys
            are filled in below; whatever you change here is applied. Their keys move into the app’s section of
            authorized_keys, so you can remove them later.
          </p>
        )}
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

        {showAccess && (
          <fieldset className="form-section">
            <legend>Access</legend>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={sudo}
                onChange={(e) => setSudo(e.target.checked)}
                disabled={!sudo && !sudoUsable}
              />
              <span>
                Administrator: can run commands as root with sudo
                {!sudoUsable && ' (not allowed on this machine)'}
              </span>
            </label>
            <div className="field">
              <span className="field-label">Groups</span>
              {groupOptions.length === 0 ? (
                <p className="meta">
                  {limits
                    ? 'This machine allows no other groups. Create one below, or add it to allowed_groups in /etc/pm-agent/agent.conf.'
                    : 'Upgrade the agent on this machine to choose groups.'}
                </p>
              ) : (
                <div className="chip-row">
                  {groupOptions.map((g) => {
                    const usable = groupUsable(g);
                    const checked = groups.includes(g);
                    return (
                      <label
                        key={g}
                        className="chip-toggle"
                        title={
                          usable
                            ? managedGroups.includes(g)
                              ? 'Created by the password manager'
                              : undefined
                            : allowed.has(g)
                              ? 'This group does not exist on the machine'
                              : 'Not allowed by /etc/pm-agent/agent.conf'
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
            </div>

            <div className="field">
              <label htmlFor="user-keys">SSH public keys</label>
              <textarea
                id="user-keys"
                className="mono key-input"
                rows={3}
                value={keysText}
                onChange={(e) => setKeysText(e.target.value)}
                placeholder="ssh-ed25519 AAAA… alice@laptop"
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="off"
              />
              {keyCheck.errors.length > 0 ? (
                <ul className="key-errors" role="alert">
                  {keyCheck.errors.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              ) : keyCheck.keys.length > 0 ? (
                <ul className="key-list">
                  {keyCheck.keys.map((k, i) => (
                    <li key={k.line}>
                      <span className="badge badge-muted">{keyTypeLabel(k)}</span>
                      <span className="mono truncate">{fingerprints[i] ?? '…'}</span>
                      {k.comment && <span className="meta truncate">{k.comment}</span>}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="meta">
                  One per line, up to {MAX_KEYS}. Ed25519, ECDSA or RSA of 3072 bits or more; no options such as
                  command=. Keys added on the machine by hand are kept.
                </p>
              )}
              {handKeys.length > 0 && (
                <p className="meta">
                  {handKeys.length} more key{handKeys.length === 1 ? ' was' : 's were'} added on the machine by hand.{' '}
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => setKeysText((t) => [t.trim(), ...handKeys].filter(Boolean).join('\n'))}
                  >
                    Manage {handKeys.length === 1 ? 'it' : 'them'} here
                  </button>
                </p>
              )}
            </div>

            <div className="field-grid">
              <div className="field">
                <label htmlFor="user-expires">Account expires</label>
                <input
                  id="user-expires"
                  type="date"
                  value={expires}
                  onChange={(e) => setExpires(e.target.value)}
                  min="2000-01-01"
                  max="9999-12-31"
                />
              </div>
              <div className="field">
                <label htmlFor="user-max-days">Password expires after (days)</label>
                <input
                  id="user-max-days"
                  inputMode="numeric"
                  value={maxDays}
                  onChange={(e) => setMaxDays(e.target.value.replace(/\D/g, ''))}
                  placeholder="Never"
                  maxLength={5}
                />
              </div>
              <div className="field">
                <label htmlFor="user-warn-days">Warn (days before)</label>
                <input
                  id="user-warn-days"
                  inputMode="numeric"
                  value={warnDays}
                  onChange={(e) => setWarnDays(e.target.value.replace(/\D/g, ''))}
                  placeholder="7"
                  maxLength={5}
                  disabled={!maxDays}
                />
              </div>
            </div>
            <p className="meta">
              {expires && expires <= today
                ? 'The expiry date has passed: the account won’t be able to log in.'
                : expires
                  ? `The account can’t log in from ${expires} on. Leave empty for never.`
                  : 'Leave empty for an account and password that never expire.'}
            </p>
          </fieldset>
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
            <p className="meta spaced-above" hidden={passwordMode === 'keep'}>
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
        {needsPassword && assigner && people.length > 0 && (
          <div className="field">
            <label htmlFor="user-assignee">Give this password to</label>
            <select id="user-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value)}>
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
                ? 'Create user'
                : mode.kind === 'adopt'
                  ? 'Adopt user'
                  : mode.kind === 'edit'
                    ? 'Save'
                    : 'Set password'}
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
