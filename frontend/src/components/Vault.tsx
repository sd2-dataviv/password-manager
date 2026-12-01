import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, createVaultApi, type Account, type Role } from '../lib/api';
import { createAssigner } from '../lib/assign';
import { CLIPBOARD_CLEAR_MS, copySecret } from '../lib/clipboard';
import type { AdminSigningKey } from '../lib/fleet';
import type { UnlockedSession } from '../lib/session';
import { useIdleLock } from '../lib/useIdleLock';
import {
  analyzeEntries,
  decryptItems,
  encryptEntry,
  isWeak,
  toEntry,
  type LoginFields,
  type LoginPayload,
  type VaultEntry,
} from '../lib/vault';
import { Activity } from './Activity';
import { AssignContext } from './AssignContext';
import { EntryDialog } from './EntryDialog';
import { EntryRow } from './EntryRow';
import { Icon, type IconName } from './Icon';
import { Machines } from './Machines';
import { SettingsDialog } from './SettingsDialog';
import { useToast } from './Toast';
import type { MachineLogin } from './UserDialog';
import { Users } from './Users';

type Filter = 'all' | 'favorites' | 'weak' | 'reused';
type Section = 'logins' | 'users' | 'machines' | 'activity';

const SECTION_INFO: Record<Section, { label: string; icon: IconName }> = {
  logins: { label: 'Logins', icon: 'key' },
  users: { label: 'Users', icon: 'user' },
  machines: { label: 'Machines', icon: 'server' },
  activity: { label: 'Activity', icon: 'activity' },
};

/** Password mode: everything is the account's own. Platform mode: admins see everyone (app/roles.py). */
const SECTIONS_BY_ROLE: Record<Role, Section[]> = {
  owner: ['logins', 'machines', 'activity'],
  admin: ['logins', 'users', 'machines', 'activity'],
  user: ['logins'],
};

const FILTERS: { key: Filter; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'favorites', label: 'Favorites' },
  { key: 'weak', label: 'Weak' },
  { key: 'reused', label: 'Reused' },
];

interface VaultProps {
  session: UnlockedSession;
  onLock: (message?: string, options?: { remote?: boolean }) => void;
  onAccountChange: (account: Account) => void;
  /** Platform mode without WorkflowHub's gate: end this session (with the gate, it would sign straight back in). */
  onSignOut?: () => void;
}

export function Vault({ session, onLock, onAccountChange, onSignOut }: VaultProps) {
  const notify = useToast();
  const api = useMemo(
    () =>
      createVaultApi(session.token, () =>
        onLock('Your session expired. Unlock your vault to continue.', { remote: false }),
      ),
    [session.token, onLock],
  );

  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const sections = SECTIONS_BY_ROLE[session.role];
  const [section, setSection] = useState<Section>('logins');
  // Unlocked once per session (platform mode asks for the admins' signing passphrase).
  const [signingKey, setSigningKey] = useState<AdminSigningKey | null>(null);
  const assigner = useMemo(() => (session.role === 'admin' ? createAssigner(api) : null), [session.role, api]);
  const [editing, setEditing] = useState<VaultEntry | 'new' | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  const reportError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) return; // vault is locking
      notify(err instanceof Error ? err.message : 'Something went wrong.', 'error');
    },
    [notify],
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const items = await api.listItems();
        const { entries: decrypted, failed } = await decryptItems(session.vaultKey, items);
        if (cancelled) return;
        setEntries(decrypted);
        if (failed) notify(`${failed} item${failed > 1 ? 's' : ''} could not be decrypted and were skipped.`, 'error');
      } catch (err) {
        if (!cancelled) reportError(err);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [api, session.vaultKey, notify, reportError]);

  useIdleLock(
    // Platform mode has no master password to unlock with, so it never auto-locks;
    // the heartbeat still keeps the server session alive.
    session.platform ? Number.MAX_SAFE_INTEGER : session.idleTimeoutMs,
    () => onLock('Vault locked after inactivity.'),
    () => void api.me().catch(() => {}),
  );

  // "/" focuses search, like many web apps.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement;
      if (
        e.key === '/' &&
        section === 'logins' &&
        !editing &&
        !settingsOpen &&
        !/^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName) &&
        !document.querySelector('dialog[open]')
      ) {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [editing, settingsOpen, section]);

  const health = useMemo(() => analyzeEntries(entries), [entries]);

  const counts = useMemo(() => {
    const c: Record<Filter, number> = { all: entries.length, favorites: 0, weak: 0, reused: 0 };
    for (const e of entries) {
      const h = health.get(e.id);
      if (e.favorite) c.favorites++;
      if (isWeak(h)) c.weak++;
      if (h?.reused) c.reused++;
    }
    return c;
  }, [entries, health]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries
      .filter((e) => {
        const h = health.get(e.id);
        if (filter === 'favorites' && !e.favorite) return false;
        if (filter === 'weak' && !isWeak(h)) return false;
        if (filter === 'reused' && !h?.reused) return false;
        return !q || [e.title, e.username, e.url, e.notes].some((f) => f.toLowerCase().includes(q));
      })
      .sort(
        (a, b) =>
          Number(b.favorite) - Number(a.favorite) || a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }),
      );
  }, [entries, health, filter, query]);

  const copy = useCallback(
    async (text: string, label: string) => {
      try {
        await copySecret(text);
        notify(`${label} copied. Clipboard clears in ${CLIPBOARD_CLEAR_MS / 1000}s.`);
      } catch {
        notify('The browser blocked clipboard access.', 'error');
      }
    },
    [notify],
  );

  async function saveEntry(fields: LoginFields) {
    const now = new Date().toISOString();
    if (editing === 'new') {
      const id = crypto.randomUUID();
      const payload: LoginPayload = { ...fields, passwordChangedAt: now };
      const item = await api.createItem(id, await encryptEntry(session.vaultKey, id, payload));
      setEntries((prev) => [...prev, toEntry(item, payload)]);
      notify('Login saved.');
    } else if (editing) {
      const payload: LoginPayload = {
        ...fields,
        passwordChangedAt: fields.password !== editing.password ? now : editing.passwordChangedAt,
      };
      const item = await api.updateItem(
        editing.id,
        await encryptEntry(session.vaultKey, editing.id, payload),
        editing.revision,
      );
      setEntries((prev) => prev.map((e) => (e.id === item.id ? toEntry(item, payload) : e)));
      notify('Login updated.');
    }
    setEditing(null);
  }

  /** Create or update the login for a machine user; returns a function that undoes it. */
  async function saveMachinePassword(login: MachineLogin): Promise<() => Promise<void>> {
    const now = new Date().toISOString();
    const existing = entries.find((e) => e.title === login.title && e.username === login.username && !e.assignedBy);
    if (existing) {
      const { id, revision: _revision, createdAt: _createdAt, updatedAt: _updatedAt, ...previous } = existing;
      const payload: LoginPayload = { ...previous, password: login.password, passwordChangedAt: now };
      const item = await api.updateItem(id, await encryptEntry(session.vaultKey, id, payload), existing.revision);
      setEntries((prev) => prev.map((e) => (e.id === id ? toEntry(item, payload) : e)));
      return async () => {
        const restored = await api.updateItem(id, await encryptEntry(session.vaultKey, id, previous), item.revision);
        setEntries((prev) => prev.map((e) => (e.id === id ? toEntry(restored, previous) : e)));
      };
    }
    const id = crypto.randomUUID();
    const payload: LoginPayload = { ...login, url: '', favorite: false, passwordChangedAt: now };
    const item = await api.createItem(id, await encryptEntry(session.vaultKey, id, payload));
    setEntries((prev) => [...prev, toEntry(item, payload)]);
    return async () => {
      await api.deleteItem(id);
      setEntries((prev) => prev.filter((e) => e.id !== id));
    };
  }

  async function deleteEntry() {
    if (!editing || editing === 'new') return;
    await api.deleteItem(editing.id);
    setEntries((prev) => prev.filter((e) => e.id !== editing.id));
    setEditing(null);
    notify('Login deleted.');
  }

  return (
    <div className="vault">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-mark">
              <Icon name="shield" />
            </span>
            <span className="brand-name">Vault</span>
          </div>
          {section === 'logins' ? (
            <div className="search">
              <Icon name="search" />
              <input
                ref={searchRef}
                type="search"
                placeholder="Search logins"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="Search logins"
              />
              <kbd>/</kbd>
            </div>
          ) : (
            <span className="spacer" />
          )}
          <div className="topbar-actions">
            {section === 'logins' && (
              <button type="button" className="btn btn-primary" onClick={() => setEditing('new')}>
                <Icon name="plus" /> <span className="hide-sm">New login</span>
              </button>
            )}
            {!session.platform && (
              <>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setSettingsOpen(true)}
                  aria-label="Settings"
                  title="Settings"
                >
                  <Icon name="settings" />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => onLock()}
                  aria-label="Lock vault"
                  title="Lock"
                >
                  <Icon name="lock" />
                </button>
              </>
            )}
            {session.platform && onSignOut && (
              <button type="button" className="icon-btn" onClick={onSignOut} aria-label="Sign out" title="Sign out">
                <Icon name="logout" />
              </button>
            )}
          </div>
        </div>
        {sections.length > 1 && (
          <nav className="sections" aria-label="Sections">
            {sections.map((key) => (
              <button
                key={key}
                type="button"
                className={`section-tab${section === key ? ' active' : ''}`}
                aria-current={section === key ? 'page' : undefined}
                onClick={() => setSection(key)}
              >
                <Icon name={SECTION_INFO[key].icon} /> {SECTION_INFO[key].label}
              </button>
            ))}
          </nav>
        )}
      </header>

      <main className="content">
        <AssignContext.Provider value={assigner}>
          {section === 'machines' && (
            <Machines
              api={api}
              vaultKey={session.vaultKey}
              passphrase={session.platform}
              unlockedKey={signingKey}
              onUnlocked={setSigningKey}
              onError={reportError}
              onSavePassword={saveMachinePassword}
            />
          )}
        </AssignContext.Provider>
        {section === 'users' && <Users api={api} onError={reportError} onCopy={copy} />}
        {section === 'activity' && <Activity api={api} onError={reportError} showActor={session.platform} />}
        {section === 'logins' && (
          <>
            <div className="toolbar">
              <div className="filters" role="tablist" aria-label="Filter logins">
                {FILTERS.map(({ key, label }) => (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={filter === key}
                    className={`filter${filter === key ? ' active' : ''}${
                      (key === 'weak' || key === 'reused') && counts[key] > 0 ? ' attention' : ''
                    }`}
                    onClick={() => setFilter(key)}
                  >
                    {label} <span className="count">{counts[key]}</span>
                  </button>
                ))}
              </div>
              <span className="account-email" title="Signed in as">
                {session.account.email}
              </span>
            </div>
            {session.platform && (
              <p className="meta spaced-below">
                The admins of this app can see and change the passwords saved here. Passwords marked “From admin” were
                given to you and are read-only.
              </p>
            )}

            {loading ? (
              <div className="empty">Decrypting your vault…</div>
            ) : visible.length === 0 ? (
              <EmptyState hasEntries={entries.length > 0} onAdd={() => setEditing('new')} />
            ) : (
              <ul className="entry-list">
                {visible.map((entry) => (
                  <EntryRow
                    key={entry.id}
                    entry={entry}
                    health={health.get(entry.id)}
                    onOpen={() => setEditing(entry)}
                    onCopy={copy}
                  />
                ))}
              </ul>
            )}
          </>
        )}
      </main>

      {editing && (
        <EntryDialog
          entry={editing === 'new' ? null : editing}
          onSave={saveEntry}
          onDelete={deleteEntry}
          onCopy={copy}
          onClose={() => setEditing(null)}
          readOnly={
            editing !== 'new' && editing.assignedBy
              ? `Given to you by ${editing.assignedBy}. You can read and copy it; only an admin can change it.`
              : undefined
          }
        />
      )}

      {settingsOpen && (
        <SettingsDialog
          api={api}
          account={session.account}
          idleTimeoutMs={session.idleTimeoutMs}
          onAccountChange={onAccountChange}
          onDone={(message) => {
            setSettingsOpen(false);
            notify(message);
          }}
          onClose={() => setSettingsOpen(false)}
        />
      )}
    </div>
  );
}

function EmptyState({ hasEntries, onAdd }: { hasEntries: boolean; onAdd: () => void }) {
  if (hasEntries) return <div className="empty">No logins match your search or filter.</div>;
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name="key" />
      </span>
      <h2>Your vault is empty</h2>
      <p>Add your first login. It's encrypted on this device before it's saved.</p>
      <button type="button" className="btn btn-primary" onClick={onAdd}>
        <Icon name="plus" /> Add a login
      </button>
    </div>
  );
}
