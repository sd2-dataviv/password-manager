/**
 * Desired-state documents (docs/linux-user-management.md, 5.3): the full list of users the admin
 * wants on one machine, signed in this browser with the admin key. Each change publishes the next
 * generation; the agent applies it only if the signature, machine and generation all check out.
 *
 * The server checks the structure too, but it can't sign, so it can't change anything.
 */
import { ApiError, type HostDetail, type HostInfo, type HostReport, type VaultApi } from './api';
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
}

/** A deleted user, kept in the document until the machine has removed them. */
export interface DocDeleted {
  name: string;
  remove_home: boolean;
  kill_sessions: boolean;
  since: number;
}

export interface DesiredState {
  v: 1;
  host_id: string;
  generation: number;
  issued_at: string;
  users: DocUser[];
  deleted: DocDeleted[];
}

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
  return { v: 1, host_id: hostId, generation: 0, issued_at: '', users: [], deleted: [] };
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
  if (doc.v !== 1 || doc.host_id !== hostId || doc.generation !== record.generation) throw new StateTamperedError();
  return doc;
}

export type Change =
  { kind: 'put'; user: DocUser } | { kind: 'delete'; name: string; removeHome: boolean; killSessions: boolean };

/**
 * The next generation with `change` applied. Deleted users stay listed until the machine has
 * applied that generation and no longer reports them, so the agent always sees how to delete.
 */
export function nextState(current: DesiredState, change: Change, report: HostReport | null): DesiredState {
  const generation = current.generation + 1;
  const applied = report?.applied_generation ?? 0;
  const stillThere = new Set(report?.inventory.users.filter((u) => u.managed).map((u) => u.name) ?? []);
  let users = current.users;
  let deleted = current.deleted.filter((d) => applied < d.since || stillThere.has(d.name));

  if (change.kind === 'put') {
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
    v: 1,
    host_id: current.host_id,
    generation,
    issued_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    users,
    deleted,
  };
}

/** Sign and publish. A 409 means someone else published first: reload and try again. */
export async function publishState(api: StateApi, key: AdminSigningKey, doc: DesiredState): Promise<DesiredState> {
  const text = JSON.stringify(doc);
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
  const local = report.inventory.users.find((u) => u.name === name);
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
