/**
 * Platform mode, admins: give a password to a platform user. It lands in their vault, encrypted
 * with their vault key (fetched from the server, which holds it in platform mode), and is
 * read-only for them. `ref` ties every copy to what it is for, so a new password replaces it.
 */
import type { AdminUser, AssignedCopy, VaultApi } from './api';
import { importVaultKey } from './crypto';
import { encryptEntry, type LoginPayload } from './vault';

/** The reference shared by every copy of a machine user's password. */
export const machineRef = (hostId: string, username: string) => `machine:${hostId}:${username}`;

export interface AssignedLogin {
  title: string;
  username: string;
  password: string;
  notes: string;
}

export interface Assigner {
  /** Everyone who can be given a password (cached for the session). */
  users: () => Promise<AdminUser[]>;
  /** Who currently has a copy of `ref`. */
  holders: (ref: string) => Promise<AssignedCopy[]>;
  /** Give `login` to `userId` (replacing their copy), and take it away from anyone else. */
  give: (ref: string, login: AssignedLogin, userId: string) => Promise<void>;
  /** Take every copy of `ref` away. */
  revoke: (ref: string) => Promise<void>;
}

export function createAssigner(api: VaultApi): Assigner {
  let users: Promise<AdminUser[]> | null = null;

  async function revokeExcept(copies: AssignedCopy[], keep: string | null) {
    for (const c of copies) if (c.user_id !== keep) await api.deleteUserItem(c.user_id, c.item_id);
  }

  return {
    users: () => {
      users ??= api.listUsers().catch((err: unknown) => {
        users = null;
        throw err;
      });
      return users;
    },
    holders: (ref) => api.findAssigned(ref),
    async give(ref, login, userId) {
      const copies = await api.findAssigned(ref);
      await revokeExcept(copies, userId);
      const vault = await api.openUserVault(userId, 'assign');
      const key = await importVaultKey(vault.vault_key);
      const payload: LoginPayload = { ...login, url: '', favorite: false, passwordChangedAt: new Date().toISOString() };
      const existing = copies.find((c) => c.user_id === userId);
      if (existing) {
        const data = await encryptEntry(key, existing.item_id, payload);
        await api.updateUserItem(userId, existing.item_id, { data, revision: existing.revision, assigned: true });
      } else {
        const id = crypto.randomUUID();
        const data = await encryptEntry(key, id, payload);
        await api.createUserItem(userId, { id, data, assigned: true, assigned_ref: ref });
      }
    },
    async revoke(ref) {
      await revokeExcept(await api.findAssigned(ref), null);
    },
  };
}
