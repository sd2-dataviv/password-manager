import { describe, expect, it } from 'vitest';
import {
  ApiError,
  type HostDetail,
  type HostInfo,
  type HostStateRecord,
  type WindowsInventory,
  type WindowsUser,
} from './api';
import { generateVaultKey } from './crypto';
import { b64encode } from './encoding';
import { createSigningKey, fingerprint, signText, trustMessage, type AdminSigningKey } from './fleet';
import { stateMessage, StateTamperedError } from './hostState';
import { HASH_LABEL, openHash, WINDOWS_PASSWORD_LABEL } from './seal';
import {
  acceptWindowsDrift,
  emptyWindowsState,
  loadWindowsState,
  nextWindowsState,
  publishWindowsState,
  sealWindowsPassword,
  userFromWindowsMachine,
  windowsAdoptProblem,
  windowsAgentCanManage,
  windowsAgentHasDrift,
  windowsGroupNameProblem,
  windowsGroupOptions,
  windowsGroupUsable,
  windowsPasswordProblem,
  windowsSyncState,
  windowsUsernameProblem,
  type WinDocUser,
} from './windowsState';

const HOST_ID = '8f0c2a5e-0000-4000-8000-000000000002';

async function adminKey(): Promise<AdminSigningKey> {
  return createSigningKey(
    {
      getSigningKey: async () => {
        throw new ApiError('none', 404);
      },
      putSigningKey: async (body) => ({ ...body, fingerprint: await fingerprint(body.public_key), created_at: '' }),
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

const account = (name: string, overrides: Partial<WinDocUser> = {}): WinDocUser => ({
  name,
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
  ...overrides,
});

const localUser = (name: string, overrides: Partial<WindowsUser> = {}): WindowsUser => ({
  name,
  sid: `S-1-5-21-1-2-3-${1000 + name.length}`,
  rid: 1001,
  full_name: '',
  description: '',
  disabled: false,
  locked_out: false,
  admin: false,
  groups: ['Users'],
  expires: null,
  password_never_expires: false,
  password_required: true,
  must_change_password: false,
  password_last_set: null,
  last_logon: null,
  microsoft_account: false,
  builtin: false,
  managed: false,
  ...overrides,
});

const inventory = (overrides: Partial<WindowsInventory> = {}): WindowsInventory => ({
  os: 'windows',
  edition: 'Professional',
  remote_desktop: true,
  users: [localUser('Administrator', { rid: 500, builtin: true }), localUser('owner', { admin: true })],
  groups: [
    { name: 'Administrators', sid: 'S-1-5-32-544', builtin: true, members: ['owner'], managed: false },
    { name: 'Remote Desktop Users', sid: 'S-1-5-32-555', builtin: true, members: [], managed: false },
    { name: 'Users', sid: 'S-1-5-32-545', builtin: true, members: [], managed: false },
  ],
  policy: { min_length: 8, max_age_days: 42, min_age_days: 0, history: 0 },
  limits: { groups: ['Remote Desktop Users', 'Hyper-V Administrators'], protected: ['owner'] },
  ...overrides,
});

const detailWith = (inv: WindowsInventory, applied: number, results: unknown = null) =>
  ({
    id: HOST_ID,
    report: { applied_generation: applied, received_at: '', inventory: inv, results },
  }) as unknown as HostDetail;

describe('Windows desired state', () => {
  it('publishes signed Windows documents and reads them back', async () => {
    const key = await adminKey();
    const api = memoryApi();
    const empty = await loadWindowsState(api, HOST_ID, key);
    expect(empty).toEqual(emptyWindowsState(HOST_ID));

    const doc = nextWindowsState(empty, { kind: 'put', user: account('Priya') }, inventory(), 0);
    await publishWindowsState(api, key, doc);
    const text = api.records[0].document;
    expect(JSON.parse(text)).toMatchObject({ v: 1, os: 'windows', generation: 1, users: [{ name: 'Priya' }] });
    expect(await loadWindowsState(api, HOST_ID, key)).toEqual(doc);
  });

  it('refuses a state the admin did not sign, or an Ubuntu one', async () => {
    const key = await adminKey();
    const api = memoryApi();
    const doc = JSON.stringify({ ...emptyWindowsState(HOST_ID), generation: 1 });
    api.records.push({
      generation: 1,
      document: doc,
      signature: await signText(await adminKey(), stateMessage(doc)),
      created_at: '',
    });
    await expect(loadWindowsState(api, HOST_ID, key)).rejects.toBeInstanceOf(StateTamperedError);

    const ubuntu = JSON.stringify({ v: 3, host_id: HOST_ID, generation: 1, users: [], deleted: [], groups: [] });
    api.records.push({
      generation: 1,
      document: ubuntu,
      signature: await signText(key, stateMessage(ubuntu)),
      created_at: '',
    });
    await expect(loadWindowsState(api, HOST_ID, key)).rejects.toBeInstanceOf(StateTamperedError);
  });

  it('treats names that differ only in case as the same account', () => {
    let doc = nextWindowsState(emptyWindowsState(HOST_ID), { kind: 'put', user: account('priya') }, null, 0);
    doc = nextWindowsState(doc, { kind: 'put', user: account('Priya', { admin: true }), was: 'priya' }, null, 1);
    expect(doc.users).toEqual([account('Priya', { admin: true })]);

    doc = nextWindowsState(doc, { kind: 'delete', name: 'PRIYA', removeProfile: true, signOut: false }, null, 2);
    expect(doc.users).toEqual([]);
    expect(doc.deleted).toEqual([{ name: 'Priya', remove_profile: true, sign_out: false, since: 3 }]);

    // Kept until the machine has applied it and no longer reports the account as managed.
    const managed = inventory({ users: [localUser('Priya', { managed: true })] });
    expect(
      nextWindowsState(doc, { kind: 'putGroup', group: { name: 'x', reapply: null } }, managed, 3).deleted,
    ).toHaveLength(1);
    expect(
      nextWindowsState(doc, { kind: 'putGroup', group: { name: 'x', reapply: null } }, inventory(), 3).deleted,
    ).toEqual([]);
  });

  it('takes members out of a group that is deleted', () => {
    let doc = nextWindowsState(
      emptyWindowsState(HOST_ID),
      { kind: 'putGroup', group: { name: 'Finance', reapply: null } },
      null,
      0,
    );
    doc = nextWindowsState(
      doc,
      { kind: 'put', user: account('priya', { groups: ['finance', 'Remote Desktop Users'] }) },
      null,
      0,
    );
    doc = nextWindowsState(doc, { kind: 'deleteGroup', name: 'FINANCE' }, null, 0);
    expect(doc.groups).toEqual([]);
    expect(doc.users[0].groups).toEqual(['Remote Desktop Users']);
  });

  it('checks new account and group names', () => {
    const doc = nextWindowsState(emptyWindowsState(HOST_ID), { kind: 'put', user: account('priya') }, null, 0);
    const inv = inventory();
    expect(windowsUsernameProblem('', doc, inv)).toMatch(/Enter/);
    expect(windowsUsernameProblem('bad/name', doc, inv)).toMatch(/Use letters/);
    expect(windowsUsernameProblem('Priya Shah', doc, inv)).toBeNull();
    expect(windowsUsernameProblem('ends.', doc, inv)).toMatch(/Use letters/);
    expect(windowsUsernameProblem('a'.repeat(21), doc, inv)).toMatch(/Use letters/);
    expect(windowsUsernameProblem('Guest', doc, inv)).toMatch(/built-in/);
    expect(windowsUsernameProblem('PRIYA', doc, inv)).toMatch(/already managed/);
    expect(windowsUsernameProblem('OWNER', doc, inv)).toMatch(/already exists/);
    expect(windowsUsernameProblem('users', doc, inv)).toMatch(/built-in/);
    expect(windowsUsernameProblem('Kiosk-01', doc, inv)).toBeNull();

    expect(windowsGroupNameProblem('Remote Desktop Users', doc, inv)).toMatch(/no spaces/);
    expect(windowsGroupNameProblem('guests', doc, inv)).toMatch(/built-in/);
    expect(windowsGroupNameProblem('Priya', doc, inv)).toMatch(/already exists/);
    expect(windowsGroupNameProblem('finance', doc, inv)).toBeNull();
  });

  it('offers allowed groups that exist, and the app’s own', () => {
    const doc = nextWindowsState(
      emptyWindowsState(HOST_ID),
      { kind: 'putGroup', group: { name: 'finance', reapply: null } },
      null,
      0,
    );
    const inv = inventory();
    expect(windowsGroupOptions(doc, inv)).toEqual(['Remote Desktop Users', 'Hyper-V Administrators', 'finance']);
    expect(windowsGroupUsable('Remote Desktop Users', doc, inv)).toBe(true);
    expect(windowsGroupUsable('Hyper-V Administrators', doc, inv)).toBe(false); // not installed
    expect(windowsGroupUsable('finance', doc, inv)).toBe(true); // created before accounts change
    expect(windowsGroupUsable('Backup Operators', doc, inv)).toBe(false);
  });

  it('checks passwords before Windows does', () => {
    expect(windowsPasswordProblem('short', 'priya', 12)).toMatch(/at least 12/);
    expect(windowsPasswordProblem('x'.repeat(257), 'priya', 12)).toMatch(/at most 256/);
    expect(windowsPasswordProblem('line\nbreak-password', 'priya', 12)).toMatch(/control/);
    expect(windowsPasswordProblem('my-Priya-password-1', 'priya', 12)).toMatch(/account name/);
    expect(windowsPasswordProblem('Correct horse 42 ✓', 'priya', 12)).toBeNull();
  });

  it('works out each account’s status from the report', () => {
    const doc = nextWindowsState(emptyWindowsState(HOST_ID), { kind: 'put', user: account('Priya') }, null, 0);
    expect(windowsSyncState('Priya', doc, detailWith(inventory(), 0))).toEqual({ state: 'pending' });
    expect(windowsSyncState('Priya', doc, detailWith(inventory(), 1))).toEqual({ state: 'missing' });
    const failed = { generation: 1, users: [{ name: 'priya', status: 'failed', error: 'policy' }], groups: [] };
    expect(windowsSyncState('Priya', doc, detailWith(inventory(), 1, failed))).toEqual({
      state: 'failed',
      error: 'policy',
    });
    const there = inventory({ users: [localUser('priya', { managed: true })] });
    expect(windowsSyncState('Priya', doc, detailWith(there, 1))).toEqual({ state: 'synced' });
    const recreated = inventory({ users: [localUser('Priya')] });
    expect(windowsSyncState('Priya', doc, detailWith(recreated, 1))).toEqual({ state: 'unconfirmed' });
  });

  it('knows which agents can apply Windows documents', () => {
    expect(windowsAgentCanManage('0.5.0')).toBe(false);
    expect(windowsAgentCanManage('0.6.0')).toBe(true);
    expect(windowsAgentCanManage('0.10.1')).toBe(true);
    expect(windowsAgentCanManage('1.0.0')).toBe(true);
  });
});

describe('sealWindowsPassword', () => {
  async function machine(key: AdminSigningKey, trusted: boolean) {
    const pair = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits',
    ]);
    const spki = b64encode(new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey)));
    const host = {
      id: HOST_ID,
      agent_public_key: spki,
      trusted_at: trusted ? '2026-12-02T12:00:00Z' : null,
      trust_signature: trusted ? await signText(key, trustMessage(HOST_ID, spki)) : null,
    } as HostInfo;
    return { host, privateKey: pair.privateKey };
  }

  it('seals the password itself, under the Windows label, for that account only', async () => {
    const key = await adminKey();
    const { host, privateKey } = await machine(key, true);
    const pw = await sealWindowsPassword(host, key, 'Priya', 'Correct horse 42 ✓', true);
    expect(pw.force_change).toBe(true);
    expect(pw.sealed).not.toContain('Correct');
    const target = { hostId: HOST_ID, username: 'Priya', passwordId: pw.id };
    expect(await openHash(pw.sealed, privateKey, { ...target, label: WINDOWS_PASSWORD_LABEL })).toBe(
      'Correct horse 42 ✓',
    );
    await expect(openHash(pw.sealed, privateKey, { ...target, label: HASH_LABEL })).rejects.toThrow();
    await expect(
      openHash(pw.sealed, privateKey, { ...target, username: 'priya2', label: WINDOWS_PASSWORD_LABEL }),
    ).rejects.toThrow();
  });

  it('refuses machines whose key is not confirmed', async () => {
    const key = await adminKey();
    const { host } = await machine(key, false);
    await expect(sealWindowsPassword(host, key, 'Priya', 'Correct horse 42', false)).rejects.toThrow(/confirmed/);
  });
});

describe('Windows drift and adoption (W3)', () => {
  const managed = (name: string) =>
    nextWindowsState(
      emptyWindowsState(HOST_ID),
      {
        kind: 'put',
        user: account(name, {
          groups: ['Remote Desktop Users'],
          password: { id: 'p1', sealed: 'v1.a.b.c', force_change: true },
        }),
      },
      null,
      0,
    );

  it('reports drift as the account status, after pending and failures', () => {
    const doc = managed('Priya');
    const drift = [{ field: 'admin' as const, expected: false, actual: true }];
    const inv = inventory({
      users: [localUser('Priya', { managed: true })],
      drift: { users: { priya: drift }, groups: {} },
    });
    expect(windowsSyncState('Priya', doc, detailWith(inv, 1))).toEqual({ state: 'drift', items: drift });
    expect(windowsSyncState('Priya', doc, detailWith(inv, 0))).toEqual({ state: 'pending' });
  });

  it('accepting takes the machine values and asks for a re-apply', () => {
    const doc = managed('Priya');
    const next = acceptWindowsDrift(
      doc.users[0],
      [
        { field: 'full_name', expected: '', actual: 'Priya Shah' },
        { field: 'disabled', expected: false, actual: true },
        { field: 'admin', expected: false, actual: true },
        { field: 'expires', expected: null, actual: '2027-01-31' },
        { field: 'password_never_expires', expected: false, actual: true },
        { field: 'groups', expected: ['Remote Desktop Users'], actual: ['finance'] },
      ],
      doc,
    );
    expect(next).toMatchObject({
      full_name: 'Priya Shah',
      disabled: true,
      admin: true,
      expires: '2027-01-31',
      password_never_expires: true,
      groups: ['finance'],
      reapply: 2,
    });
    expect(next.password?.force_change).toBe(false); // can't stay pending with a password that never expires
  });

  it('adopts an existing account as it is, and knows who can’t be adopted', () => {
    const doc = emptyWindowsState(HOST_ID);
    const inv = inventory();
    const priya = localUser('Priya Shah', {
      full_name: 'Priya',
      admin: true,
      groups: ['Administrators', 'Remote Desktop Users', 'Users', 'Backup Operators'],
      expires: '2027-05-01',
    });
    expect(windowsAdoptProblem(priya, doc, inv)).toBeNull();
    expect(userFromWindowsMachine(priya, doc, inv)).toEqual(
      account('Priya Shah', {
        full_name: 'Priya',
        adopted: true,
        admin: true,
        groups: ['Remote Desktop Users'],
        expires: '2027-05-01',
      }),
    );
    expect(windowsAdoptProblem(localUser('Administrator', { rid: 500, builtin: true }), doc, inv)).toMatch(/Built-in/);
    expect(windowsAdoptProblem(localUser('ms', { microsoft_account: true }), doc, inv)).toMatch(/Microsoft/);
    expect(windowsAdoptProblem(localUser('unknown', { microsoft_account: null }), doc, inv)).toMatch(/won’t say/);
    expect(windowsAdoptProblem(localUser('OWNER'), doc, inv)).toMatch(/Protected/);
    expect(windowsAdoptProblem(localUser('a+b'), doc, inv)).toMatch(/can’t be managed/);
    expect(windowsAdoptProblem(localUser('priya', { managed: true }), doc, inv)).toMatch(/Already/);
  });

  it('knows which agents report drift', () => {
    expect(windowsAgentHasDrift('0.6.0')).toBe(false);
    expect(windowsAgentHasDrift('0.7.0')).toBe(true);
  });
});
