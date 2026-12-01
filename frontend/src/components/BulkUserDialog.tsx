import { useMemo, useState, type FormEvent } from 'react';
import type { HostInfo, VaultApi } from '../lib/api';
import type { AdminSigningKey, HostTrust } from '../lib/fleet';
import {
  agentIsOutdated,
  GECOS_RE,
  loadDesiredState,
  nextState,
  NO_ACCESS,
  publishState,
  sealNewPassword,
  SHELLS,
  USERNAME_RE,
  usernameProblem,
  type DocUser,
} from '../lib/hostState';
import { generatePassword } from '../lib/passwordTools';
import { parseKeyList } from '../lib/sshkeys';
import { Modal } from './Modal';
import { vaultTitle, type SavePassword } from './UserDialog';

const generate = () =>
  generatePassword({ length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true });

type Outcome = { host: HostInfo; status: 'created' | 'updated' | 'skipped' | 'failed' | 'running'; message?: string };

interface BulkUserDialogProps {
  api: VaultApi;
  hosts: HostInfo[];
  trust: Map<string, HostTrust>;
  signingKey: AdminSigningKey;
  onSavePassword: SavePassword;
  onDone: () => void;
  onClose: () => void;
}

/**
 * FR-19: one user definition applied to several machines. Each machine gets its own signed
 * document, and (if chosen) its own generated password, saved in the vault as user@machine.
 * A machine where the definition can't apply (group not allowed, user exists unmanaged...) is
 * skipped with the reason; the others still go ahead.
 */
export function BulkUserDialog({
  api,
  hosts,
  trust,
  signingKey,
  onSavePassword,
  onDone,
  onClose,
}: BulkUserDialogProps) {
  const eligible = hosts.filter((h) => trust.get(h.id)?.state === 'verified' && !agentIsOutdated(h.agent_version));
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [name, setName] = useState('');
  const [gecos, setGecos] = useState('');
  const [shell, setShell] = useState('/bin/bash');
  const [sudo, setSudo] = useState(false);
  const [groupsText, setGroupsText] = useState('');
  const [keysText, setKeysText] = useState('');
  const [expires, setExpires] = useState('');
  const [passwordMode, setPasswordMode] = useState<'generate' | 'none'>('generate');
  const [forceChange, setForceChange] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<Outcome[] | null>(null);
  const keyCheck = useMemo(() => parseKeyList(keysText), [keysText]);
  const running = outcomes?.some((o) => o.status === 'running') ?? false;

  function toggle(id: string, on: boolean) {
    setSelected((s) => {
      const next = new Set(s);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function applyTo(host: HostInfo, base: Omit<DocUser, 'password' | 'create_home' | 'locked'>): Promise<Outcome> {
    const detail = await api.getHost(host.id);
    const report = detail.report;
    if (!report) return { host, status: 'skipped', message: 'The machine hasn’t reported yet.' };
    const desired = await loadDesiredState(api, host.id, signingKey);
    const existing = desired.users.find((u) => u.name === base.name);
    if (!existing) {
      const problem = usernameProblem(base.name, desired, report);
      if (problem) return { host, status: 'skipped', message: problem };
    }
    const limits = report.inventory.limits;
    const allowed = new Set([...(limits?.groups ?? []), ...desired.groups.map((g) => g.name)]);
    const onMachine = new Set([
      ...(report.inventory.groups ?? []).map((g) => g.name),
      ...desired.groups.map((g) => g.name),
    ]);
    const wanted = [...base.groups, ...(base.sudo ? ['sudo'] : [])];
    const notAllowed = wanted.filter((g) => !allowed.has(g));
    if (notAllowed.length) return { host, status: 'skipped', message: `Not allowed here: ${notAllowed.join(', ')}.` };
    const missing = wanted.filter((g) => !onMachine.has(g));
    if (missing.length) return { host, status: 'skipped', message: `Not on this machine: ${missing.join(', ')}.` };
    if (limits?.shells.length && !limits.shells.includes(base.shell)) {
      return { host, status: 'skipped', message: `${base.shell} isn’t allowed or installed here.` };
    }

    let undo: (() => Promise<void>) | null = null;
    try {
      let password = existing?.password ?? null;
      if (passwordMode === 'generate') {
        const value = generate();
        password = await sealNewPassword(host, signingKey, base.name, value, forceChange);
        undo = await onSavePassword({
          title: vaultTitle(base.name, host),
          username: base.name,
          password: value,
          notes: `Local user on ${host.hostname}, managed from Machines.`,
        });
      }
      const user: DocUser = {
        ...base,
        password,
        create_home: existing?.create_home ?? true,
        locked: existing?.locked ?? false,
        max_days: existing?.max_days ?? null,
        warn_days: existing?.warn_days ?? null,
        adopted: existing?.adopted ?? false,
        reapply: existing?.reapply ?? null,
      };
      await publishState(api, signingKey, nextState(desired, { kind: 'put', user }, report));
      return { host, status: existing ? 'updated' : 'created' };
    } catch (err) {
      if (undo) await undo().catch(() => {});
      throw err;
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const username = name.trim();
    const groups = [...new Set(groupsText.split(/[\s,]+/).filter(Boolean))].sort();
    if (!USERNAME_RE.test(username)) return setError('Enter a username: lowercase letters, digits, "-" and "_".');
    if (!GECOS_RE.test(gecos.trim())) return setError('The full name can’t contain “:”, “,” or control characters.');
    const badGroup = groups.find((g) => !USERNAME_RE.test(g) || g === 'sudo');
    if (badGroup)
      return setError(
        badGroup === 'sudo' ? 'Use the administrator setting for sudo.' : `“${badGroup}” isn’t a group name.`,
      );
    if (keyCheck.errors.length) return setError(`Fix the SSH keys first. ${keyCheck.errors[0]}`);
    const targets = eligible.filter((h) => selected.has(h.id));
    if (!targets.length) return setError('Choose at least one machine.');

    const base = {
      ...NO_ACCESS,
      name: username,
      gecos: gecos.trim(),
      shell,
      sudo,
      groups,
      ssh_keys: keyCheck.keys.map((k) => k.line),
      expires: expires || null,
    };
    const results: Outcome[] = targets.map((host) => ({ host, status: 'running' }));
    setOutcomes([...results]);
    // One machine at a time: each publish is a separate signed document, and a failure on one
    // machine must not stop the others.
    for (let i = 0; i < targets.length; i++) {
      try {
        results[i] = await applyTo(targets[i], base);
      } catch (err) {
        results[i] = { host: targets[i], status: 'failed', message: err instanceof Error ? err.message : 'Failed.' };
      }
      setOutcomes([...results]);
    }
    onDone();
  }

  if (outcomes) {
    const done = outcomes.filter((o) => o.status === 'created' || o.status === 'updated').length;
    return (
      <Modal
        title={`${name.trim()} on ${outcomes.length} machine${outcomes.length === 1 ? '' : 's'}`}
        onClose={onClose}
      >
        <div className="form">
          <ul className="bulk-results">
            {outcomes.map((o) => (
              <li key={o.host.id}>
                <span
                  className={`badge ${
                    o.status === 'running'
                      ? 'badge-muted'
                      : o.status === 'failed'
                        ? 'badge-danger'
                        : o.status === 'skipped'
                          ? 'badge-warn'
                          : 'badge-ok'
                  }`}
                >
                  {o.status === 'running' ? 'Working…' : o.status[0].toUpperCase() + o.status.slice(1)}
                </span>
                <span>{o.host.name}</span>
                {o.message && <span className="meta">{o.message}</span>}
              </li>
            ))}
          </ul>
          {!running && (
            <p className="meta">
              {done} of {outcomes.length} published; each machine applies its change when it next checks in.
              {passwordMode === 'generate' && done > 0 && ' Each one’s password is in your vault as user@machine.'}
            </p>
          )}
          <footer className="modal-footer">
            <span className="spacer" />
            <button type="button" className="btn btn-primary" onClick={onClose} disabled={running}>
              Done
            </button>
          </footer>
        </div>
      </Modal>
    );
  }

  return (
    <Modal title="Add a user to several machines" onClose={onClose} wide>
      <form className="form" onSubmit={submit}>
        <div className="field-grid">
          <div className="field">
            <label htmlFor="bulk-name">Username</label>
            <input
              id="bulk-name"
              className="mono"
              value={name}
              onChange={(e) => setName(e.target.value.toLowerCase())}
              placeholder="deploy"
              maxLength={32}
              autoFocus
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="bulk-gecos">Full name</label>
            <input id="bulk-gecos" value={gecos} onChange={(e) => setGecos(e.target.value)} maxLength={128} />
          </div>
          <div className="field">
            <label htmlFor="bulk-shell">Login shell</label>
            <select id="bulk-shell" className="select" value={shell} onChange={(e) => setShell(e.target.value)}>
              {SHELLS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={sudo} onChange={(e) => setSudo(e.target.checked)} />
          <span>Administrator: can run commands as root with sudo</span>
        </label>
        <div className="field-grid">
          <div className="field">
            <label htmlFor="bulk-groups">Other groups</label>
            <input
              id="bulk-groups"
              className="mono"
              value={groupsText}
              onChange={(e) => setGroupsText(e.target.value)}
              placeholder="docker, users"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="bulk-expires">Account expires</label>
            <input id="bulk-expires" type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </div>
        </div>
        <div className="field">
          <label htmlFor="bulk-keys">SSH public keys</label>
          <textarea
            id="bulk-keys"
            className="mono key-input"
            rows={3}
            value={keysText}
            onChange={(e) => setKeysText(e.target.value)}
            placeholder="ssh-ed25519 AAAA… deploy@ci"
            spellCheck={false}
          />
          {keyCheck.errors.length > 0 && (
            <ul className="key-errors" role="alert">
              {keyCheck.errors.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          )}
        </div>
        <div className="field">
          <span className="field-label">Password</span>
          <label className="checkbox">
            <input type="radio" checked={passwordMode === 'generate'} onChange={() => setPasswordMode('generate')} />
            <span>Generate a different password for each machine and save each in my vault</span>
          </label>
          <label className="checkbox">
            <input type="radio" checked={passwordMode === 'none'} onChange={() => setPasswordMode('none')} />
            <span>Don’t set one (SSH keys only; an existing user keeps their password)</span>
          </label>
          {passwordMode === 'generate' && (
            <label className="checkbox">
              <input type="checkbox" checked={forceChange} onChange={(e) => setForceChange(e.target.checked)} />
              <span>Must choose a new password at next login</span>
            </label>
          )}
        </div>
        <div className="field">
          <span className="field-label">
            Machines ({selected.size} of {eligible.length} chosen)
          </span>
          {eligible.length === 0 ? (
            <p className="meta">No confirmed machines with agent 0.3 or later.</p>
          ) : (
            <div className="machine-picker">
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={selected.size === eligible.length}
                  onChange={(e) => setSelected(new Set(e.target.checked ? eligible.map((h) => h.id) : []))}
                />
                <span>All</span>
              </label>
              {eligible.map((h) => (
                <label key={h.id} className="checkbox">
                  <input
                    type="checkbox"
                    checked={selected.has(h.id)}
                    onChange={(e) => toggle(h.id, e.target.checked)}
                  />
                  <span>
                    {h.name} <span className="meta">{h.hostname}</span>
                  </span>
                </label>
              ))}
            </div>
          )}
          <p className="meta">
            Already managed there: the user is updated (their password kept unless one is generated). Machines where it
            can’t apply are skipped with the reason.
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
          <button type="submit" className="btn btn-primary">
            Apply to {selected.size} machine{selected.size === 1 ? '' : 's'}
          </button>
        </footer>
      </form>
    </Modal>
  );
}
