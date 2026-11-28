import { describe, expect, it } from 'vitest';
import { ApiError, type HostInfo, type HostReport, type HostStateRecord, type InventoryUser } from './api';
import { generateVaultKey } from './crypto';
import { b64encode } from './encoding';
import { createSigningKey, fingerprint, signText, trustMessage, verifyText, type AdminSigningKey } from './fleet';
import {
  emptyState,
  agentIsOutdated,
  groupNameProblem,
  groupSyncState,
  loadDesiredState,
  nextState,
  NO_ACCESS,
  publishState,
  sealNewPassword,
  stateMessage,
  StateTamperedError,
  syncState,
  usernameProblem,
  type DesiredState,
  type DocUser,
} from './hostState';
import { openHash } from './seal';
import { sha512crypt } from './sha512crypt';

const HOST_ID = '8f0c2a5e-0000-4000-8000-000000000001';

async function adminKey(): Promise<AdminSigningKey> {
  let record: Parameters<typeof fingerprint>[0] | null = null;
  return createSigningKey(
    {
      getSigningKey: async () => {
        throw new ApiError('none', 404);
      },
      putSigningKey: async (body) => {
        record = body.public_key;
        return { ...body, fingerprint: await fingerprint(record), created_at: '' };
      },
    },
    await generateVaultKey(),
  );
}

function memoryApi() {
  const api = {
    records: [] as HostStateRecord[],
    async getHostState(_id: string) {
      const last = api.records.at(-1);
      if (!last) throw new ApiError('No state', 404);
      return last;
    },
    async putHostState(_id: string, body: { generation: number; document: string; signature: string }) {
      const record = { ...body, created_at: '' };
      api.records.push(record);
      return record;
    },
  };
  return api;
}

const user = (name: string, overrides: Partial<DocUser> = {}): DocUser => ({
  name,
  gecos: '',
  shell: '/bin/bash',
  create_home: true,
  locked: false,
  password: null,
  ...NO_ACCESS,
  ...overrides,
});

const inv = (name: string, managed = true) => ({ name, uid: 1001, managed }) as InventoryUser;
const report = (applied: number, users: InventoryUser[] = [], results: HostReport['results'] = null): HostReport => ({
  received_at: '',
  applied_generation: applied,
  inventory: { users },
  results,
});

describe('desired state', () => {
  it('publishes signed generations and reads them back', async () => {
    const key = await adminKey();
    const api = memoryApi();
    expect(await loadDesiredState(api, HOST_ID, key)).toEqual(emptyState(HOST_ID));

    const first = nextState(emptyState(HOST_ID), { kind: 'put', user: user('alice') }, null);
    expect(first.generation).toBe(1);
    expect(first.issued_at).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    await publishState(api, key, first);

    const record = api.records[0];
    expect(record.document).toBe(JSON.stringify(first));
    // The exact text is signed with the domain prefix the server and agent check.
    expect(await verifyText(key.publicKey, record.signature, `pm:state:v1\n${record.document}`)).toBe(true);
    expect(await loadDesiredState(api, HOST_ID, key)).toEqual(first);
  });

  it('refuses a state the admin did not sign', async () => {
    const key = await adminKey();
    const api = memoryApi();
    const doc = nextState(emptyState(HOST_ID), { kind: 'put', user: user('alice') }, null);
    await publishState(api, await adminKey(), doc); // someone else's key
    await expect(loadDesiredState(api, HOST_ID, key)).rejects.toBeInstanceOf(StateTamperedError);

    // Our signature, but presented as another machine's state.
    const text = JSON.stringify({ ...doc, host_id: '00000000-0000-4000-8000-000000000000' });
    api.records.push({
      generation: 1,
      document: text,
      signature: await signText(key, stateMessage(text)),
      created_at: '',
    });
    await expect(loadDesiredState(api, HOST_ID, key)).rejects.toBeInstanceOf(StateTamperedError);
  });

  it('updates, deletes and keeps tombstones until the machine has removed the user', () => {
    let doc = nextState(emptyState(HOST_ID), { kind: 'put', user: user('alice') }, null);
    doc = nextState(doc, { kind: 'put', user: user('bob') }, null);
    doc = nextState(doc, { kind: 'put', user: user('alice', { locked: true }) }, null);
    expect(doc.users.map((u) => [u.name, u.locked])).toEqual([
      ['alice', true],
      ['bob', false],
    ]);

    doc = nextState(doc, { kind: 'delete', name: 'alice', removeHome: true, killSessions: false }, null);
    expect(doc.users.map((u) => u.name)).toEqual(['bob']);
    expect(doc.deleted).toEqual([{ name: 'alice', remove_home: true, kill_sessions: false, since: 4 }]);

    // Not applied yet, or applied but alice still there (e.g. logged in): kept.
    const later = { kind: 'put', user: user('bob', { gecos: 'Bob' }) } as const;
    expect(nextState(doc, later, report(3, [inv('alice'), inv('bob')])).deleted).toHaveLength(1);
    expect(nextState(doc, later, report(4, [inv('alice'), inv('bob')])).deleted).toHaveLength(1);
    // Applied and gone: dropped.
    expect(nextState(doc, later, report(4, [inv('bob')])).deleted).toEqual([]);
  });

  it('checks new usernames', () => {
    const doc: DesiredState = { ...emptyState(HOST_ID), users: [user('alice')] };
    doc.deleted = [{ name: 'gone', remove_home: false, kill_sessions: false, since: 1 }];
    const r = report(1, [inv('alice'), inv('dave', false)]);
    expect(usernameProblem('carol', doc, r)).toBeNull();
    expect(usernameProblem('Carol', doc, r)).toMatch(/lowercase/);
    expect(usernameProblem('9lives', doc, r)).toMatch(/lowercase/);
    expect(usernameProblem('a'.repeat(33), doc, r)).toMatch(/lowercase/);
    expect(usernameProblem('root', doc, r)).toMatch(/system account/);
    expect(usernameProblem('alice', doc, r)).toMatch(/already managed/);
    expect(usernameProblem('gone', doc, r)).toMatch(/being deleted/);
    expect(usernameProblem('dave', doc, r)).toMatch(/already exists/);
  });

  it('works out each user’s status from the report', () => {
    const doc: DesiredState = { ...emptyState(HOST_ID), generation: 3, users: [user('alice'), user('bob')] };
    const detail = (r: HostReport | null) => ({ report: r }) as never;
    expect(syncState('alice', doc, detail(null))).toEqual({ state: 'pending' });
    expect(syncState('alice', doc, detail(report(2, [inv('alice')])))).toEqual({ state: 'pending' });
    const results = { generation: 3, users: [{ name: 'bob', status: 'failed' as const, error: 'boom' }] };
    const r = report(3, [inv('alice')], results);
    expect(syncState('alice', doc, detail(r))).toEqual({ state: 'synced' });
    expect(syncState('bob', doc, detail(r))).toEqual({ state: 'failed', error: 'boom' });
    expect(syncState('alice', doc, detail(report(3, [inv('alice', false)])))).toEqual({ state: 'unconfirmed' });
    expect(syncState('alice', doc, detail(report(3, [])))).toEqual({ state: 'missing' });
  });

  it('reads milestone 2 (version 1) documents as version 2', async () => {
    const key = await adminKey();
    const api = memoryApi();
    const { sudo, groups, ssh_keys, expires, max_days, warn_days, ...v1user } = user('alice');
    void [sudo, groups, ssh_keys, expires, max_days, warn_days];
    const text = JSON.stringify({
      v: 1,
      host_id: HOST_ID,
      generation: 1,
      issued_at: '2026-11-01T00:00:00Z',
      users: [v1user],
      deleted: [],
    });
    api.records.push({
      generation: 1,
      document: text,
      signature: await signText(key, stateMessage(text)),
      created_at: '',
    });
    const doc = await loadDesiredState(api, HOST_ID, key);
    expect(doc).toMatchObject({ v: 2, groups: [], users: [user('alice')] });
    // The next change is published as version 2.
    expect(nextState(doc, { kind: 'put', user: user('bob') }, null).v).toBe(2);
  });

  it('adds and deletes managed groups, taking members out first', () => {
    let doc = nextState(emptyState(HOST_ID), { kind: 'putGroup', group: { name: 'deploy', gid: null } }, null);
    doc = nextState(doc, { kind: 'put', user: user('alice', { groups: ['deploy', 'docker'], sudo: true }) }, null);
    expect(doc.groups).toEqual([{ name: 'deploy', gid: null }]);
    doc = nextState(doc, { kind: 'deleteGroup', name: 'deploy' }, null);
    expect(doc.groups).toEqual([]);
    expect(doc.users[0]).toMatchObject({ groups: ['docker'], sudo: true });
    expect(doc.generation).toBe(3);
  });

  it('checks new group names', () => {
    const doc: DesiredState = { ...emptyState(HOST_ID), groups: [{ name: 'deploy', gid: null }] };
    const r: HostReport = {
      ...report(1, [inv('alice')]),
      inventory: {
        users: [inv('alice')],
        groups: [{ name: 'devs', gid: 1005, members: [], managed: false }],
        limits: { groups: ['sudo', 'docker'], shells: ['/bin/bash'] },
      },
    };
    expect(groupNameProblem('web', doc, r)).toBeNull();
    expect(groupNameProblem('Web', doc, r)).toMatch(/lowercase/);
    expect(groupNameProblem('deploy', doc, r)).toMatch(/already managed/);
    expect(groupNameProblem('docker', doc, r)).toMatch(/system group/);
    expect(groupNameProblem('root', doc, r)).toMatch(/system group/);
    expect(groupNameProblem('devs', doc, r)).toMatch(/already exists/);
    expect(groupNameProblem('alice', doc, r)).toMatch(/already exists/);
  });

  it('works out each group’s status from the report', () => {
    const doc: DesiredState = { ...emptyState(HOST_ID), generation: 2, groups: [{ name: 'deploy', gid: null }] };
    const detail = (r: HostReport | null) => ({ report: r }) as never;
    const withGroups = (groups: { name: string; managed: boolean }[], results: HostReport['results'] = null) => ({
      ...report(2, [], results),
      inventory: { users: [], groups: groups.map((g) => ({ ...g, gid: 1001, members: [] })) },
    });
    expect(groupSyncState('deploy', doc, detail(report(1)))).toEqual({ state: 'pending' });
    expect(groupSyncState('deploy', doc, detail(withGroups([{ name: 'deploy', managed: true }])))).toEqual({
      state: 'synced',
    });
    expect(groupSyncState('deploy', doc, detail(withGroups([])))).toEqual({ state: 'missing' });
    const failed = { generation: 2, users: [], groups: [{ name: 'deploy', status: 'failed' as const, error: 'boom' }] };
    expect(groupSyncState('deploy', doc, detail(withGroups([], failed)))).toEqual({ state: 'failed', error: 'boom' });
  });

  it('knows which agents are too old for version 2 documents', () => {
    expect(['0.1.0', '0.2.0', '0.2.9'].map(agentIsOutdated)).toEqual([true, true, true]);
    expect(['0.3.0', '0.3.1', '0.10.0', '1.0.0'].map(agentIsOutdated)).toEqual([false, false, false, false]);
  });
});

describe('sealNewPassword', () => {
  async function machine(key: AdminSigningKey, trusted: boolean) {
    const pair = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits',
    ]);
    const spki = b64encode(new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey)));
    const host = {
      id: HOST_ID,
      agent_public_key: spki,
      trusted_at: trusted ? '2026-11-28T12:00:00Z' : null,
      trust_signature: trusted ? await signText(key, trustMessage(HOST_ID, spki)) : null,
    } as HostInfo;
    return { host, privateKey: pair.privateKey };
  }

  it('seals a SHA-512-crypt hash only that machine can open, for that user', async () => {
    const key = await adminKey();
    const { host, privateKey } = await machine(key, true);
    const pw = await sealNewPassword(host, key, 'alice', 'Correct-horse-battery-42', true);
    expect(pw.force_change).toBe(true);
    expect(pw.sealed_hash).not.toContain('$6$');
    const hash = await openHash(pw.sealed_hash, privateKey, { hostId: HOST_ID, username: 'alice', passwordId: pw.id });
    expect(sha512crypt('Correct-horse-battery-42', hash)).toBe(hash);
  });

  it('refuses machines whose key is not confirmed, or was swapped', async () => {
    const key = await adminKey();
    const { host } = await machine(key, false);
    await expect(sealNewPassword(host, key, 'alice', 'Correct-horse-battery-42', false)).rejects.toThrow(/confirmed/);

    const trusted = (await machine(key, true)).host;
    const other = (await machine(key, true)).host;
    const swapped = { ...trusted, agent_public_key: other.agent_public_key }; // server swapped the key
    await expect(sealNewPassword(swapped, key, 'alice', 'Correct-horse-battery-42', false)).rejects.toThrow(
      /confirmed/,
    );
  });
});
