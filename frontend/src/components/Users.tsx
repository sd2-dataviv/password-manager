import { useCallback, useEffect, useMemo, useState } from 'react';
import type { AdminUser, VaultApi } from '../lib/api';
import { importVaultKey } from '../lib/crypto';
import { formatRelative } from '../lib/format';
import { analyzeEntries, decryptItems, encryptEntry, toEntry, type LoginPayload, type VaultEntry } from '../lib/vault';
import { EntryDialog } from './EntryDialog';
import { EntryRow } from './EntryRow';
import { Icon } from './Icon';
import { useToast } from './Toast';

interface UsersProps {
  api: VaultApi;
  onError: (err: unknown) => void;
  onCopy: (text: string, label: string) => void;
}

/** Platform mode, admins: everyone who has signed in, and their vaults. */
export function Users({ api, onError, onCopy }: UsersProps) {
  const [users, setUsers] = useState<AdminUser[] | null>(null);
  const [open, setOpen] = useState<AdminUser | null>(null);

  const refresh = useCallback(() => {
    api.listUsers().then(setUsers, onError);
  }, [api, onError]);
  useEffect(refresh, [refresh]);

  if (open) {
    return (
      <UserVault
        api={api}
        user={open}
        onError={onError}
        onCopy={onCopy}
        onBack={() => {
          setOpen(null);
          refresh();
        }}
      />
    );
  }

  return (
    <>
      <div className="toolbar">
        <p className="meta">
          Everyone who has opened this app. As an admin you can read and change their saved passwords, and give them
          passwords they can read but not change. Each time you open someone’s vault, it’s recorded in Activity.
        </p>
      </div>
      {users === null ? (
        <div className="empty">Loading users…</div>
      ) : users.length === 0 ? (
        <div className="empty">No one has signed in yet.</div>
      ) : (
        <ul className="entry-list">
          {users.map((u) => (
            <li
              key={u.id}
              className="entry"
              tabIndex={0}
              onClick={() => setOpen(u)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && e.target === e.currentTarget) setOpen(u);
              }}
            >
              <span className="avatar machine-avatar" aria-hidden="true">
                <Icon name="user" />
              </span>
              <div className="entry-main">
                <div className="entry-title">
                  <span className="truncate">{u.email}</span>
                </div>
                <div className="entry-sub truncate">
                  {u.item_count} saved password{u.item_count === 1 ? '' : 's'}
                  {u.assigned_count ? ` (${u.assigned_count} given by admins)` : ''} · joined{' '}
                  {formatRelative(u.created_at)}
                </div>
              </div>
              <div className="entry-badges">{u.role === 'admin' && <span className="badge badge-ok">Admin</span>}</div>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

interface UserVaultProps {
  api: VaultApi;
  user: AdminUser;
  onError: (err: unknown) => void;
  onCopy: (text: string, label: string) => void;
  onBack: () => void;
}

/** One user's vault, opened by an admin: read, change, delete, or give a read-only password. */
function UserVault({ api, user, onError, onCopy, onBack }: UserVaultProps) {
  const notify = useToast();
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [entries, setEntries] = useState<VaultEntry[] | null>(null);
  const [editing, setEditing] = useState<VaultEntry | 'new' | null>(null);
  const [assigned, setAssigned] = useState(true);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const vault = await api.openUserVault(user.id);
        const vaultKey = await importVaultKey(vault.vault_key);
        const { entries: decrypted, failed } = await decryptItems(vaultKey, vault.items);
        if (cancelled) return;
        setKey(vaultKey);
        setEntries(decrypted);
        if (failed) notify(`${failed} item${failed > 1 ? 's' : ''} could not be decrypted.`, 'error');
      } catch (err) {
        if (!cancelled) onError(err);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [api, user.id, notify, onError]);

  const health = useMemo(() => analyzeEntries(entries ?? []), [entries]);
  const sorted = useMemo(
    () => [...(entries ?? [])].sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' })),
    [entries],
  );

  function openEntry(entry: VaultEntry | 'new') {
    setAssigned(entry === 'new' ? true : entry.assignedBy !== null);
    setEditing(entry);
  }

  async function save(fields: Omit<LoginPayload, 'passwordChangedAt'>) {
    if (!key || !editing) return;
    const now = new Date().toISOString();
    if (editing === 'new') {
      const id = crypto.randomUUID();
      const payload: LoginPayload = { ...fields, passwordChangedAt: now };
      const item = await api.createUserItem(user.id, { id, data: await encryptEntry(key, id, payload), assigned });
      setEntries((prev) => [...(prev ?? []), toEntry(item, payload)]);
      notify(assigned ? `Given to ${user.email}.` : `Saved in ${user.email}’s vault.`);
    } else {
      const payload: LoginPayload = {
        ...fields,
        passwordChangedAt: fields.password !== editing.password ? now : editing.passwordChangedAt,
      };
      const item = await api.updateUserItem(user.id, editing.id, {
        data: await encryptEntry(key, editing.id, payload),
        revision: editing.revision,
        assigned,
      });
      setEntries((prev) => (prev ?? []).map((e) => (e.id === item.id ? toEntry(item, payload) : e)));
      notify('Saved.');
    }
    setEditing(null);
  }

  async function remove() {
    if (!editing || editing === 'new') return;
    await api.deleteUserItem(user.id, editing.id);
    setEntries((prev) => (prev ?? []).filter((e) => e.id !== editing.id));
    setEditing(null);
    notify('Deleted.');
  }

  return (
    <>
      <div className="page-header">
        <button type="button" className="btn btn-ghost btn-sm" onClick={onBack}>
          <Icon name="back" /> Users
        </button>
        <h2 className="truncate">{user.email}</h2>
        {user.role === 'admin' && <span className="badge badge-ok">Admin</span>}
        <span className="spacer" />
        <button type="button" className="btn btn-primary btn-sm" onClick={() => openEntry('new')} disabled={!key}>
          <Icon name="plus" /> Give a password
        </button>
      </div>
      {entries === null ? (
        <div className="empty">Opening the vault…</div>
      ) : sorted.length === 0 ? (
        <div className="empty">No saved passwords.</div>
      ) : (
        <ul className="entry-list">
          {sorted.map((entry) => (
            <EntryRow
              key={entry.id}
              entry={entry}
              health={health.get(entry.id)}
              onOpen={() => openEntry(entry)}
              onCopy={onCopy}
            />
          ))}
        </ul>
      )}
      {editing && (
        <EntryDialog
          entry={editing === 'new' ? null : editing}
          newTitle={`Give ${user.email} a password`}
          onSave={save}
          onDelete={remove}
          onCopy={onCopy}
          onClose={() => setEditing(null)}
        >
          <label className="checkbox">
            <input type="checkbox" checked={assigned} onChange={(e) => setAssigned(e.target.checked)} />
            <span>Read-only for {user.email} (only admins can change or delete it)</span>
          </label>
        </EntryDialog>
      )}
    </>
  );
}
