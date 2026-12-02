import { useState, type FormEvent } from 'react';
import type { HostInfo, VaultApi } from '../lib/api';
import { windowsReport, type AdminSigningKey, type HostTrust } from '../lib/fleet';
import { generatePassword } from '../lib/passwordTools';
import {
  loadWindowsState,
  nextWindowsState,
  publishWindowsState,
  sealWindowsPassword,
  WIN_TEXT_RE,
  WIN_USERNAME_RE,
  windowsAgentCanManage,
  windowsGroupUsable,
  windowsUsernameProblem,
  type WinDocUser,
} from '../lib/windowsState';
import { Modal } from './Modal';
import { vaultTitle, type SavePassword } from './UserDialog';

const generate = () =>
  generatePassword({ length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true });

type Outcome = { host: HostInfo; status: 'created' | 'updated' | 'skipped' | 'failed' | 'running'; message?: string };

interface WindowsBulkDialogProps {
  api: VaultApi;
  /** Windows machines only: a bulk action targets machines of one operating system (W-17). */
  hosts: HostInfo[];
  trust: Map<string, HostTrust>;
  signingKey: AdminSigningKey;
  onSavePassword: SavePassword;
  onDone: () => void;
  onClose: () => void;
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * W-17: one account applied to several Windows machines. Each machine gets its own signed
 * document and (if chosen) its own generated password, saved in the vault as account@machine.
 * A machine where the account can't apply (group not allowed, account exists unmanaged...) is
 * skipped with the reason; the others still go ahead.
 */
export function WindowsBulkDialog({
  api,
  hosts,
  trust,
  signingKey,
  onSavePassword,
  onDone,
  onClose,
}: WindowsBulkDialogProps) {
  const eligible = hosts.filter((h) => trust.get(h.id)?.state === 'verified' && windowsAgentCanManage(h.agent_version));
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [name, setName] = useState('');
  const [fullName, setFullName] = useState('');
  const [description, setDescription] = useState('');
  const [admin, setAdmin] = useState(false);
  const [remoteDesktop, setRemoteDesktop] = useState(true);
  const [groupsText, setGroupsText] = useState('');
  const [expires, setExpires] = useState('');
  const [passwordMode, setPasswordMode] = useState<'generate' | 'none'>('generate');
  const [forceChange, setForceChange] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<Outcome[] | null>(null);
  const running = outcomes?.some((o) => o.status === 'running') ?? false;

  function toggle(id: string, on: boolean) {
    setSelected((s) => {
      const next = new Set(s);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function applyTo(
    host: HostInfo,
    base: Pick<WinDocUser, 'name' | 'full_name' | 'description' | 'admin' | 'groups' | 'expires'>,
  ): Promise<Outcome> {
    const detail = await api.getHost(host.id);
    const report = windowsReport(detail);
    if (!report) return { host, status: 'skipped', message: 'The machine hasn’t reported yet.' };
    const inventory = report.inventory;
    const desired = await loadWindowsState(api, host.id, signingKey);
    const existing = desired.users.find((u) => same(u.name, base.name));
    if (!existing) {
      const problem = windowsUsernameProblem(base.name, desired, inventory);
      if (problem) return { host, status: 'skipped', message: problem };
    }
    // Remote Desktop Users is only useful where the edition can accept Remote Desktop.
    const groups = base.groups.filter((g) => inventory.remote_desktop || !same(g, 'Remote Desktop Users'));
    const unusable = groups.filter((g) => !windowsGroupUsable(g, desired, inventory));
    if (unusable.length) {
      return { host, status: 'skipped', message: `Not allowed or not on this machine: ${unusable.join(', ')}.` };
    }

    let undo: (() => Promise<void>) | null = null;
    try {
      let password = existing?.password ?? null;
      if (passwordMode === 'generate') {
        const value = generate();
        password = await sealWindowsPassword(host, signingKey, base.name, value, forceChange);
        undo = await onSavePassword({
          title: vaultTitle(base.name, host),
          username: base.name,
          password: value,
          notes: `Local Windows account on ${host.hostname}, managed from Machines.`,
        });
      }
      const neverExpires = existing?.password_never_expires ?? false;
      if (password?.force_change && neverExpires) password = { ...password, force_change: false };
      const user: WinDocUser = {
        ...base,
        name: existing?.name ?? base.name,
        groups,
        adopted: existing?.adopted ?? false,
        disabled: existing?.disabled ?? false,
        password_never_expires: neverExpires,
        password,
        reapply: existing?.reapply ?? null,
      };
      const next = nextWindowsState(
        desired,
        { kind: 'put', user, was: existing?.name },
        inventory,
        report.applied_generation,
      );
      await publishWindowsState(api, signingKey, next);
      return { host, status: existing ? 'updated' : 'created' };
    } catch (err) {
      if (undo) await undo().catch(() => {});
      throw err;
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const account = name.trim();
    const extra = groupsText
      .split(',')
      .map((g) => g.trim())
      .filter(Boolean);
    const groups = [...new Set([...(remoteDesktop ? ['Remote Desktop Users'] : []), ...extra])].sort((a, b) =>
      a.localeCompare(b),
    );
    if (!WIN_USERNAME_RE.test(account)) {
      return setError('Enter an account name: letters, digits, spaces, ".", "-" and "_" (up to 20).');
    }
    if (!WIN_TEXT_RE.test(fullName.trim()) || !WIN_TEXT_RE.test(description.trim())) {
      return setError('The full name and description can’t contain control characters.');
    }
    const implicit = groups.find((g) => same(g, 'Administrators') || same(g, 'Users'));
    if (implicit) return setError('Use the Administrator setting for Administrators; Users is always included.');
    const targets = eligible.filter((h) => selected.has(h.id));
    if (!targets.length) return setError('Choose at least one machine.');

    const base = {
      name: account,
      full_name: fullName.trim(),
      description: description.trim(),
      admin,
      groups,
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
              {passwordMode === 'generate' && done > 0 && ' Each one’s password is in your vault as account@machine.'}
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
    <Modal title="Add an account to several Windows machines" onClose={onClose} wide>
      <form className="form" onSubmit={submit}>
        <div className="field-grid">
          <div className="field">
            <label htmlFor="wbulk-name">Account name</label>
            <input
              id="wbulk-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="frontdesk"
              maxLength={20}
              autoFocus
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="wbulk-full-name">Full name</label>
            <input
              id="wbulk-full-name"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              maxLength={256}
            />
          </div>
          <div className="field">
            <label htmlFor="wbulk-description">Description</label>
            <input
              id="wbulk-description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              maxLength={256}
            />
          </div>
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={admin} onChange={(e) => setAdmin(e.target.checked)} />
          <span>Administrator: full control of these computers</span>
        </label>
        <label className="checkbox">
          <input type="checkbox" checked={remoteDesktop} onChange={(e) => setRemoteDesktop(e.target.checked)} />
          <span>Remote Desktop Users (left out on Home editions, which can’t accept Remote Desktop)</span>
        </label>
        <div className="field-grid">
          <div className="field">
            <label htmlFor="wbulk-groups">Other groups</label>
            <input
              id="wbulk-groups"
              value={groupsText}
              onChange={(e) => setGroupsText(e.target.value)}
              placeholder="finance, Hyper-V Administrators"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="wbulk-expires">Account expires</label>
            <input id="wbulk-expires" type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </div>
        </div>
        <div className="field">
          <span className="field-label">Password</span>
          <label className="checkbox">
            <input type="radio" checked={passwordMode === 'generate'} onChange={() => setPasswordMode('generate')} />
            <span>Generate a different password for each machine and save each in my vault</span>
          </label>
          <label className="checkbox">
            <input type="radio" checked={passwordMode === 'none'} onChange={() => setPasswordMode('none')} />
            <span>
              Don’t set one (an existing account keeps its password; a new one can’t sign in until you set one)
            </span>
          </label>
          {passwordMode === 'generate' && (
            <label className="checkbox">
              <input type="checkbox" checked={forceChange} onChange={(e) => setForceChange(e.target.checked)} />
              <span>Must choose a new password at next sign-in</span>
            </label>
          )}
        </div>
        <div className="field">
          <span className="field-label">
            Machines ({selected.size} of {eligible.length} chosen)
          </span>
          {eligible.length === 0 ? (
            <p className="meta">No confirmed Windows machines with agent 0.6 or later.</p>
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
            Already managed there: the account is updated (its password kept unless one is generated). Machines where it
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
