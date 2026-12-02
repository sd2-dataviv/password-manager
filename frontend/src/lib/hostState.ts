/**
 * Desired-state documents (docs/linux-user-management.md, 5.3): the full list of users the admin
 * wants on one machine, signed in this browser with the admin key. Each change publishes the next
 * generation; the agent applies it only if the signature, machine and generation all check out.
 *
 * The server checks the structure too, but it can't sign, so it can't change anything.
 */
import {
  ApiError,
  type DriftItem,
  type HostDetail,
  type HostInfo,
  type HostReport,
  type InventoryUser,
  type VaultApi,
} from './api';
import { checkHostTrust, signText, verifyText, type AdminSigningKey } from './fleet';
import { sealHash } from './seal';
import { hashPassword } from './sha512crypt';

export interface DocPassword {
  /** New id for every new password, so the agent sets each password exactly once. */
  id: string;
  sealed_hash: string;
  force_change: boolean;
}

export interface DocUser {
  name: string;
  gecos: string;
  shell: string;
  create_home: boolean;
  locked: boolean;
  password: DocPassword | null;
  /** Member of the sudo group (FR-7). */
  sudo: boolean;
  /** Other groups, from the machine's allow-list or the app's own groups (FR-8). */
  groups: string[];
  /** authorized_keys lines (FR-10). */
  ssh_keys: string[];
  /** Account expiry date, YYYY-MM-DD (FR-11). */
  expires: string | null;
  /** Days before the password must be changed; null for never. */
  max_days: number | null;
  /** Days of warning before that; null for the system default (7). */
  warn_days: number | null;
  /** An existing user the app took over (FR-14). */
  adopted: boolean;
  /** Generation in which the admin asked to make the machine match this user again (FR-16). */
  reapply: number | null;
}

/** A group the app creates on the machine (FR-9). */
export interface DocGroup {
  name: string;
  gid: number | null;
  /** Generation in which the admin asked to re-create it after it was deleted by hand. */
  reapply: number | null;
}

/** A deleted user, kept in the document until the machine has removed them. */
export interface DocDeleted {
  name: string;
  remove_home: boolean;
  kill_sessions: boolean;
  since: number;
}

/**
 * Version 3 adds `adopted` and `reapply`. Documents are published as version 2 until one of
 * those is used, so machines on agent 0.3 keep working until then.
 */
export interface DesiredState {
  v: 2 | 3;
  host_id: string;
  generation: number;
  issued_at: string;
  groups: DocGroup[];
  users: DocUser[];
  deleted: DocDeleted[];
}

/** Agents older than this can't apply version 2 documents. */
export const MIN_AGENT_VERSION = '0.3.0';
/** Adoption, drift reports and re-apply (version 3 documents). */
export const DRIFT_AGENT_VERSION = '0.4.0';

function versionBelow(version: string, min: string): boolean {
  const parts = (v: string) => v.split('.').map((n) => parseInt(n, 10) || 0);
  const [a, b] = [parts(version), parts(min)];
  for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) < b[i];
  return false;
}

export const agentIsOutdated = (version: string) => versionBelow(version, MIN_AGENT_VERSION);
export const agentHasDrift = (version: string) => !versionBelow(version, DRIFT_AGENT_VERSION);

/** Settings for a user that has none of the access settings yet. */
export const NO_ACCESS = {
  sudo: false,
  groups: [] as string[],
  ssh_keys: [] as string[],
  expires: null,
  max_days: null,
  warn_days: null,
  adopted: false,
  reapply: null,
} satisfies Partial<DocUser>;

// The same rules as backend/app/fleet_schemas.py and agent/pm_agent/document.py.
export const USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
// eslint-disable-next-line no-control-regex
export const GECOS_RE = /^[^:,\x00-\x1f\x7f]{0,128}$/;
export const MIN_PASSWORD_LENGTH = 12; // decision Q6
/** The agent's default allow-list (agent.conf `allowed_shells`). */
export const SHELLS = ['/bin/bash', '/bin/sh', '/usr/bin/zsh', '/usr/bin/fish'] as const;
export const RESERVED_USERNAMES = new Set(
  (
    'root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc gnats nobody ' +
    'systemd-network systemd-resolve systemd-timesync messagebus syslog sshd _apt polkitd'
  ).split(' '),
);

/** What the admin signs. Must match backend/app/desired_state.py and the agent. */
export const stateMessage = (document: string) => `pm:state:v1\n${document}`;

export class StateTamperedError extends Error {
  constructor() {
    super(
      "The server returned changes for this machine that you didn't sign. Don't make changes until the server " +
        'has been checked.',
    );
    this.name = 'StateTamperedError';
  }
}

export function emptyState(hostId: string): DesiredState {
  return { v: 2, host_id: hostId, generation: 0, issued_at: '', groups: [], users: [], deleted: [] };
}

/** Older documents are read with the newer settings at their defaults. */
function upgrade(doc: Omit<DesiredState, 'v' | 'groups'> & { v: 1 | 2 | 3; groups?: DocGroup[] }): DesiredState {
  return {
    ...doc,
    v: doc.v === 3 ? 3 : 2,
    groups: (doc.groups ?? []).map((g) => ({ ...g, reapply: g.reapply ?? null })),
    users: doc.users.map((u) => ({ ...NO_ACCESS, ...u })),
  };
}

/** The lowest version that can carry the document: version 3 only once its fields are used. */
function documentVersion(users: DocUser[], groups: DocGroup[]): 2 | 3 {
  return users.some((u) => u.adopted || u.reapply !== null) || groups.some((g) => g.reapply !== null) ? 3 : 2;
}

/** The exact text that is signed and published. */
export function documentText(doc: DesiredState): string {
  if (doc.v === 3) return JSON.stringify(doc);
  const users = doc.users.map(({ adopted: _a, reapply: _r, ...u }) => u);
  const groups = doc.groups.map(({ reapply: _r, ...g }) => g);
  return JSON.stringify({ ...doc, groups, users });
}

type StateApi = Pick<VaultApi, 'getHostState' | 'putHostState'>;

/** The latest published state, after checking it carries our own signature. */
export async function loadDesiredState(api: StateApi, hostId: string, key: AdminSigningKey): Promise<DesiredState> {
  let record;
  try {
    record = await api.getHostState(hostId);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return emptyState(hostId);
    throw err;
  }
  if (!(await verifyText(key.publicKey, record.signature, stateMessage(record.document)))) {
    throw new StateTamperedError();
  }
  let doc: DesiredState;
  try {
    doc = JSON.parse(record.document) as DesiredState;
  } catch {
    throw new StateTamperedError();
  }
  if (![1, 2, 3].includes(doc.v) || doc.host_id !== hostId || doc.generation !== record.generation) {
    throw new StateTamperedError();
  }
  return upgrade(doc);
}

export type Change =
  | { kind: 'put'; user: DocUser }
  | { kind: 'delete'; name: string; removeHome: boolean; killSessions: boolean }
  | { kind: 'putGroup'; group: DocGroup }
  | { kind: 'deleteGroup'; name: string };

/**
 * The next generation with `change` applied. Deleted users stay listed until the machine has
 * applied that generation and no longer reports them, so the agent always sees how to delete.
 */
export function nextState(current: DesiredState, change: Change, report: HostReport | null): DesiredState {
  const generation = current.generation + 1;
  const applied = report?.applied_generation ?? 0;
  const stillThere = new Set(report?.inventory.users.filter((u) => u.managed).map((u) => u.name) ?? []);
  let users = current.users;
  let groups = current.groups;
  let deleted = current.deleted.filter((d) => applied < d.since || stillThere.has(d.name));

  if (change.kind === 'putGroup') {
    groups = [...groups.filter((g) => g.name !== change.group.name), change.group];
  } else if (change.kind === 'deleteGroup') {
    groups = groups.filter((g) => g.name !== change.name);
    // Nobody can be in a group that is going away.
    users = users.map((u) =>
      u.groups.includes(change.name) ? { ...u, groups: u.groups.filter((g) => g !== change.name) } : u,
    );
  } else if (change.kind === 'put') {
    const exists = users.some((u) => u.name === change.user.name);
    users = exists ? users.map((u) => (u.name === change.user.name ? change.user : u)) : [...users, change.user];
    deleted = deleted.filter((d) => d.name !== change.user.name);
  } else {
    users = users.filter((u) => u.name !== change.name);
    deleted = [
      ...deleted.filter((d) => d.name !== change.name),
      { name: change.name, remove_home: change.removeHome, kill_sessions: change.killSessions, since: generation },
    ];
  }
  return {
    v: documentVersion(users, groups),
    host_id: current.host_id,
    generation,
    issued_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    groups,
    users,
    deleted,
  };
}

/** Sign and publish. A 409 means someone else published first: reload and try again. */
export async function publishState(api: StateApi, key: AdminSigningKey, doc: DesiredState): Promise<DesiredState> {
  const text = documentText(doc);
  const signature = await signText(key, stateMessage(text));
  await api.putHostState(doc.host_id, { generation: doc.generation, document: text, signature });
  return doc;
}

/**
 * Hash `password` and seal the hash to the machine. Refuses unless the machine's current key
 * carries the admin's signature, so a server that swapped the key gets nothing it can open.
 */
export async function sealNewPassword(
  host: HostInfo,
  key: AdminSigningKey,
  username: string,
  password: string,
  forceChange: boolean,
): Promise<DocPassword> {
  if ((await checkHostTrust(host, key)).state !== 'verified') {
    throw new Error("This machine's key isn't confirmed, so passwords can't be sent to it.");
  }
  const id = globalThis.crypto.randomUUID();
  const sealed = await sealHash(hashPassword(password), {
    hostId: host.id,
    agentPublicKey: host.agent_public_key,
    username,
    passwordId: id,
  });
  return { id, sealed_hash: sealed, force_change: forceChange };
}

/** Problems with a new group name, or null. */
export function groupNameProblem(name: string, current: DesiredState, report: HostReport | null): string | null {
  if (!name) return 'Enter a group name.';
  if (!USERNAME_RE.test(name)) {
    return 'Use lowercase letters, digits, "-" and "_" (up to 32), starting with a letter or "_".';
  }
  if (current.groups.some((g) => g.name === name)) return `${name} is already managed on this machine.`;
  if (RESERVED_USERNAMES.has(name) || report?.inventory.limits?.groups.includes(name)) {
    return `${name} is a system group.`;
  }
  if (report?.inventory.groups?.some((g) => g.name === name) || report?.inventory.users.some((u) => u.name === name)) {
    return `A group or user named ${name} already exists on the machine.`;
  }
  return null;
}

/** Problems with a new username, or null. */
export function usernameProblem(name: string, current: DesiredState, report: HostReport | null): string | null {
  if (!name) return 'Enter a username.';
  if (!USERNAME_RE.test(name)) {
    return 'Use lowercase letters, digits, "-" and "_" (up to 32), starting with a letter or "_".';
  }
  if (RESERVED_USERNAMES.has(name)) return `${name} is a system account.`;
  if (current.users.some((u) => u.name === name)) return `${name} is already managed on this machine.`;
  if (current.deleted.some((d) => d.name === name)) return `${name} is still being deleted. Try again shortly.`;
  if (report?.inventory.users.some((u) => u.name === name)) {
    return `A user named ${name} already exists on the machine. Taking over existing users isn't supported yet.`;
  }
  return null;
}

export type SyncState =
  | { state: 'synced' }
  | { state: 'pending' }
  | { state: 'failed'; error: string }
  /** Changed on the machine by hand since it was applied (agent 0.4+). */
  | { state: 'drift'; items: DriftItem[] }
  /** The machine has a user by this name, but doesn't report it as one the app manages. */
  | { state: 'unconfirmed' }
  | { state: 'missing' };

/** Where a managed user stands on the machine, from its latest report. */
export function syncState(name: string, desired: DesiredState, detail: HostDetail): SyncState {
  const report = detail.report;
  if (!report) return { state: 'pending' };
  const results = report.results;
  const failure =
    results && !results.error && results.generation === report.applied_generation
      ? results.users.find((r) => r.name === name && r.status === 'failed')
      : undefined;
  if (report.applied_generation < desired.generation) return { state: 'pending' };
  if (failure) return { state: 'failed', error: failure.error || 'Failed' };
  const drift = report.inventory.drift?.users[name];
  if (drift?.length) return { state: 'drift', items: drift };
  const local = report.inventory.users.find((u) => u.name === name);
  if (!local) return { state: 'missing' };
  if (!local.managed) return { state: 'unconfirmed' };
  return { state: 'synced' };
}

/** Where a managed group stands on the machine. */
export function groupSyncState(name: string, desired: DesiredState, detail: HostDetail): SyncState {
  const report = detail.report;
  if (!report || report.applied_generation < desired.generation) return { state: 'pending' };
  const results = report.results;
  const failure =
    results && !results.error && results.generation === report.applied_generation
      ? results.groups?.find((r) => r.name === name && r.status === 'failed')
      : undefined;
  if (failure) return { state: 'failed', error: failure.error || 'Failed' };
  const drift = report.inventory.drift?.groups[name];
  if (drift?.length) return { state: 'drift', items: drift };
  const local = report.inventory.groups?.find((g) => g.name === name);
  if (!local) return { state: 'missing' };
  if (!local.managed) return { state: 'unconfirmed' };
  return { state: 'synced' };
}

/** Set when the machine refused the latest document as a whole (bad signature, replay, ...). */
export function documentError(desired: DesiredState, detail: HostDetail): string | null {
  const results = detail.report?.results;
  if (!results?.error) return null;
  return results.generation >= desired.generation ? results.error : null;
}

// --- Milestone 4: resolving drift (FR-16) and adopting users (FR-14) ------------------------

/** Make the machine match this user's settings again (re-creating it if it was deleted). */
export function reapplyUser(user: DocUser, desired: DesiredState): DocUser {
  return { ...user, reapply: desired.generation + 1 };
}

/** Take the machine's values for the settings that drifted, then make the agent record them. */
export function acceptDrift(user: DocUser, items: DriftItem[], desired: DesiredState): DocUser {
  const next: DocUser = { ...user, reapply: desired.generation + 1 };
  for (const { field, actual } of items) {
    if (field === 'gecos' && typeof actual === 'string') next.gecos = actual.split(',')[0].replace(/:/g, '');
    else if (field === 'shell' && typeof actual === 'string') next.shell = actual;
    else if (field === 'locked' && typeof actual === 'boolean') next.locked = actual;
    else if (field === 'expires') next.expires = typeof actual === 'string' ? actual : null;
    else if (field === 'max_days') next.max_days = typeof actual === 'number' && actual >= 1 ? actual : null;
    else if (field === 'warn_days') next.warn_days = typeof actual === 'number' ? actual : null;
    else if (field === 'sudo' && typeof actual === 'boolean') next.sudo = actual;
    else if (field === 'groups' && Array.isArray(actual)) next.groups = [...actual].filter((g) => g !== 'sudo').sort();
    else if (field === 'ssh_keys' && Array.isArray(actual)) next.ssh_keys = actual.filter((k) => typeof k === 'string');
  }
  return next;
}

/** Drift that can only be resolved by no longer managing the user or group. */
/** The user or group was deleted and re-created by hand (a new UID or GID, or on Windows a new SID). */
export const onlyStopManaging = (items: DriftItem[]) =>
  items.some((i) => i.field === 'uid' || i.field === 'gid' || i.field === 'sid');
export const isGone = (items: DriftItem[]) => items.some((i) => i.field === 'exists');

/** Why an existing machine user can't be adopted, or null. */
export function adoptProblem(local: InventoryUser, desired: DesiredState, report: HostReport | null): string | null {
  if (local.managed || desired.users.some((u) => u.name === local.name)) return 'Already managed here.';
  if (desired.deleted.some((d) => d.name === local.name)) return 'Being deleted.';
  if (!USERNAME_RE.test(local.name)) return 'This username can’t be managed (uppercase or special characters).';
  if (RESERVED_USERNAMES.has(local.name) || report?.inventory.limits?.protected?.includes(local.name)) {
    return 'Protected on this machine (never_touch in /etc/pm-agent/agent.conf).';
  }
  return null;
}

/** A document user describing an existing machine user as it is now, to adopt it. */
export function userFromMachine(local: InventoryUser, desired: DesiredState, report: HostReport | null): DocUser {
  const limits = report?.inventory.limits;
  const manageable = new Set([...(limits?.groups ?? []), ...desired.groups.map((g) => g.name)]);
  const locked = local.locked && local.password_set;
  const expires =
    local.account_expires && !(locked && local.account_expires === '1970-01-01') ? local.account_expires : null;
  return {
    name: local.name,
    gecos: local.gecos.split(',')[0].replace(/:/g, '').slice(0, 128),
    shell: local.shell,
    create_home: true,
    locked,
    password: null,
    sudo: local.groups.includes('sudo'),
    groups: local.groups.filter((g) => g !== 'sudo' && g !== local.name && manageable.has(g)).sort(),
    ssh_keys: local.ssh_keys ?? [],
    expires,
    max_days: local.password_max_days && local.password_max_days < 99_999 ? local.password_max_days : null,
    warn_days: local.password_warn_days ?? null,
    adopted: true,
    reapply: null,
  };
}
