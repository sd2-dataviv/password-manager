import { describe, expect, it } from 'vitest';
import type { AdminItem, AssignedCopy, VaultApi } from './api';
import { createAssigner, machineRef } from './assign';
import { importVaultKey, randomBytes } from './crypto';
import { b64encode } from './encoding';
import { decryptItems } from './vault';

/** The admin API in memory: two users with their own vault keys. */
function fakeAdminApi() {
  const keys: Record<string, string> = { u1: b64encode(randomBytes(32)), u2: b64encode(randomBytes(32)) };
  const vaults: Record<string, (AdminItem & { assigned_ref?: string | null })[]> = { u1: [], u2: [] };
  const opened: string[] = [];
  const api = {
    listUsers: async () => [],
    openUserVault: async (userId: string, purpose: string) => {
      opened.push(`${userId}:${purpose}`);
      return { user: {} as never, vault_key: keys[userId], items: vaults[userId] };
    },
    createUserItem: async (
      userId: string,
      body: { id: string; data: string; assigned: boolean; assigned_ref?: string },
    ) => {
      const item = {
        id: body.id,
        data: body.data,
        revision: 1,
        created_at: '',
        updated_at: '',
        assigned_by: body.assigned ? 'admin@example.com' : null,
        assigned_ref: body.assigned_ref ?? null,
      };
      vaults[userId].push(item);
      return item;
    },
    updateUserItem: async (userId: string, itemId: string, body: { data: string; revision: number }) => {
      const item = vaults[userId].find((i) => i.id === itemId)!;
      if (item.revision !== body.revision) throw new Error('conflict');
      Object.assign(item, { data: body.data, revision: item.revision + 1 });
      return item;
    },
    deleteUserItem: async (userId: string, itemId: string) => {
      vaults[userId] = vaults[userId].filter((i) => i.id !== itemId);
    },
    findAssigned: async (ref: string): Promise<AssignedCopy[]> =>
      Object.entries(vaults).flatMap(([userId, items]) =>
        items
          .filter((i) => i.assigned_ref === ref)
          .map((i) => ({ user_id: userId, email: `${userId}@example.com`, item_id: i.id, revision: i.revision })),
      ),
  };
  return { api: api as unknown as VaultApi, vaults, keys, opened };
}

async function passwordsOf(fake: ReturnType<typeof fakeAdminApi>, userId: string) {
  const { entries, failed } = await decryptItems(await importVaultKey(fake.keys[userId]), fake.vaults[userId]);
  expect(failed).toBe(0);
  return entries.map((e) => [e.title, e.password, e.assignedBy]);
}

describe('giving a machine password to a platform user', () => {
  const ref = machineRef('host-1', 'alice');
  const login = (password: string) => ({ title: 'alice@web-01', username: 'alice', password, notes: '' });

  it('puts a read-only copy in their vault, encrypted with their key, and keeps it current', async () => {
    const fake = fakeAdminApi();
    const assigner = createAssigner(fake.api);
    await assigner.give(ref, login('first-password'), 'u1');
    expect(await passwordsOf(fake, 'u1')).toEqual([['alice@web-01', 'first-password', 'admin@example.com']]);

    // A new password replaces the copy rather than adding another.
    await assigner.give(ref, login('second-password'), 'u1');
    expect(await passwordsOf(fake, 'u1')).toEqual([['alice@web-01', 'second-password', 'admin@example.com']]);
    expect(fake.vaults.u1[0].revision).toBe(2);
    expect(fake.opened).toEqual(['u1:assign', 'u1:assign']);
  });

  it('moves to another user, and can be taken away', async () => {
    const fake = fakeAdminApi();
    const assigner = createAssigner(fake.api);
    await assigner.give(ref, login('pw-1'), 'u1');
    await assigner.give(ref, login('pw-2'), 'u2');
    expect(fake.vaults.u1).toEqual([]);
    expect(await passwordsOf(fake, 'u2')).toEqual([['alice@web-01', 'pw-2', 'admin@example.com']]);

    await assigner.revoke(ref);
    expect(fake.vaults.u2).toEqual([]);
  });

  it('leaves the user’s other passwords alone', async () => {
    const fake = fakeAdminApi();
    const assigner = createAssigner(fake.api);
    await assigner.give(machineRef('host-1', 'bob'), login('bob-pw'), 'u1');
    await assigner.give(ref, login('alice-pw'), 'u1');
    await assigner.revoke(ref);
    expect((await passwordsOf(fake, 'u1')).map(([, password]) => password)).toEqual(['bob-pw']);
  });
});
