/**
 * Desired-state documents for Windows machines (docs/windows-user-management.md 3.2, milestone W2).
 *
 * Signed, published and checked exactly like the Ubuntu ones (hostState.ts), with their own shape:
 * `"os": "windows"` at the top, and the account's password itself sealed to the machine (Windows
 * can't take a hash). Windows names are case-insensitive, so names are compared that way here.
 * Must match backend/app/fleet_schemas.py and agent/pm_agent/windows/document.py.
 */
import {
  ApiError,
  type DriftItem,
  type HostDetail,
  type HostInfo,
  type VaultApi,
  type WindowsInventory,
  type WindowsUser,
} from './api';
import { checkHostTrust, signText, verifyText, windowsReport, type AdminSigningKey } from './fleet';
import { StateTamperedError, stateMessage, type SyncState } from './hostState';
import { sealHash, WINDOWS_PASSWORD_LABEL } from './seal';

export interface WinDocPassword {
  /** New for every password, so the agent sets each one exactly once. */
  id: string;
  sealed: string;
  /** "User must change password at next sign-in". */
  force_change: boolean;
}

export interface WinDocUser {
  name: string;
  full_name: string;
  description: string;
  /** An existing account the app took over (milestone W3). */
  adopted: boolean;
  disabled: boolean;
  /** Member of Administrators. */
  admin: boolean;
  /** Allowed built-in groups by English name ("Remote Desktop Users"), and the app's own groups. */
  groups: string[];
  /** First day the account can no longer sign in, YYYY-MM-DD (as Windows and `chage -E` count); null for never. */
  expires: string | null;
  password_never_expires: boolean;
  password: WinDocPassword | null;
  /** Generation in which the admin asked to make the machine match this account again. */
  reapply: number | null;
}

/** A local group the app creates on the machine. */
export interface WinDocGroup {
  name: string;
  reapply: number | null;
}

/** A deleted account, kept in the document until the machine has removed it. */
export interface WinDocDeleted {
  name: string;
  /** Also delete C:\Users\<name> and the account's registry hive. */
  remove_profile: boolean;
  /** Sign the account out first if it is signed in (otherwise the deletion waits). */
  sign_out: boolean;
  since: number;
}

export interface WindowsDesiredState {
  v: 1;
  os: 'windows';
  host_id: string;
  generation: number;
  issued_at: string;
  users: WinDocUser[];
  deleted: WinDocDeleted[];
  groups: WinDocGroup[];
}

/** The first agent that applies Windows documents. */
export const WINDOWS_MANAGE_AGENT_VERSION = '0.6.0';
/** The first that reports drift (W-14). */
export const WINDOWS_DRIFT_AGENT_VERSION = '0.7.0';

function atLeast(version: string, min: string): boolean {
  const parts = (v: string) => v.split('.').map((n) => parseInt(n, 10) || 0);
  const [a, b] = [parts(version), parts(min)];
  for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) > b[i];
  return true;
}

export const windowsAgentCanManage = (version: string) => atLeast(version, WINDOWS_MANAGE_AGENT_VERSION);
export const windowsAgentHasDrift = (version: string) => atLeast(version, WINDOWS_DRIFT_AGENT_VERSION);

// Stricter than Windows: no character Windows treats specially, no trailing "." or space. Inner
// spaces are allowed ("Priya Shah"), so existing accounts can be adopted.
export const WIN_USERNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-])?$/;
export const WIN_APP_GROUP_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9_-])?$/;
// eslint-disable-next-line no-control-regex
export const WIN_TEXT_RE = /^[^\x00-\x1f\x7f]{0,256}$/;
export const MAX_WINDOWS_PASSWORD = 256;
export const WINDOWS_RESERVED_USERNAMES = new Set(
  (
    'administrator guest defaultaccount wdagutilityaccount system localsystem localservice networkservice ' +
    'everyone administrators users guests'
  ).split(' '),
);
/** Handled by their own setting (Administrators) or for every account (Users). */
const IMPLICIT_GROUPS = new Set(['administrators', 'users']);
/** Built-in groups (English names); the app can't create groups with these names. */
const BUILTIN_GROUPS = new Set(
  [
    'Access Control Assistance Operators',
    'Administrators',
    'Backup Operators',
    'Cryptographic Operators',
    'Device Owners',
    'Distributed COM Users',
    'Event Log Readers',
    'Guests',
    'Hyper-V Administrators',
    'IIS_IUSRS',
    'Network Configuration Operators',
    'Performance Log Users',
    'Performance Monitor Users',
    'Power Users',
    'Remote Desktop Users',
    'Remote Management Users',
    'Replicator',
    'System Managed Accounts Group',
    'Users',
  ].map((g) => g.toLowerCase()),
);

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export function emptyWindowsState(hostId: string): WindowsDesiredState {
  return { v: 1, os: 'windows', host_id: hostId, generation: 0, issued_at: '', users: [], deleted: [], groups: [] };
}

type StateApi = Pick<VaultApi, 'getHostState' | 'putHostState'>;

/** The latest published state, after checking it carries our own signature. */
export async function loadWindowsState(
  api: StateApi,
  hostId: string,
  key: AdminSigningKey,
): Promise<WindowsDesiredState> {
  let record;
  try {
    record = await api.getHostState(hostId);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return emptyWindowsState(hostId);
    throw err;
  }
  if (!(await verifyText(key.publicKey, record.signature, stateMessage(record.document)))) {
    throw new StateTamperedError();
  }
  let doc: WindowsDesiredState;
  try {
    doc = JSON.parse(record.document) as WindowsDesiredState;
  } catch {
    throw new StateTamperedError();
  }
  if (doc.v !== 1 || doc.os !== 'windows' || doc.host_id !== hostId || doc.generation !== record.generation) {
    throw new StateTamperedError();
  }
  return doc;
}

export type WinChange =
  | { kind: 'put'; user: WinDocUser; /** The name before an edit, when only its case changed. */ was?: string }
  | { kind: 'delete'; name: string; removeProfile: boolean; signOut: boolean }
  | { kind: 'putGroup'; group: WinDocGroup }
  | { kind: 'deleteGroup'; name: string };

/**
 * The next generation with `change` applied. Deleted accounts stay listed until the machine has
 * applied that generation and no longer reports them as managed.
 */
export function nextWindowsState(
  current: WindowsDesiredState,
  change: WinChange,
  inventory: WindowsInventory | null,
  applied: number,
): WindowsDesiredState {
  const generation = current.generation + 1;
  const stillThere = new Set(inventory?.users.filter((u) => u.managed).map((u) => u.name.toLowerCase()) ?? []);
  let { users, groups } = current;
  let deleted = current.deleted.filter((d) => applied < d.since || stillThere.has(d.name.toLowerCase()));

  if (change.kind === 'putGroup') {
    groups = [...groups.filter((g) => !same(g.name, change.group.name)), change.group];
  } else if (change.kind === 'deleteGroup') {
    groups = groups.filter((g) => !same(g.name, change.name));
    users = users.map((u) =>
      u.groups.some((g) => same(g, change.name)) ? { ...u, groups: u.groups.filter((g) => !same(g, change.name)) } : u,
    );
  } else if (change.kind === 'put') {
    const was = change.was ?? change.user.name;
    const exists = users.some((u) => same(u.name, was));
    users = exists ? users.map((u) => (same(u.name, was) ? change.user : u)) : [...users, change.user];
    deleted = deleted.filter((d) => !same(d.name, change.user.name));
  } else {
    const gone = users.find((u) => same(u.name, change.name));
    users = users.filter((u) => !same(u.name, change.name));
    deleted = [
      ...deleted.filter((d) => !same(d.name, change.name)),
      {
        name: gone?.name ?? change.name,
        remove_profile: change.removeProfile,
        sign_out: change.signOut,
        since: generation,
      },
    ];
  }
  return {
    v: 1,
    os: 'windows',
    host_id: current.host_id,
    generation,
    issued_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    users,
    deleted,
    groups,
  };
}

/** Sign and publish. A 409 means someone else published first: reload and try again. */
export async function publishWindowsState(
  api: StateApi,
  key: AdminSigningKey,
  doc: WindowsDesiredState,
): Promise<WindowsDesiredState> {
  const text = JSON.stringify(doc);
  const signature = await signText(key, stateMessage(text));
  await api.putHostState(doc.host_id, { generation: doc.generation, document: text, signature });
  return doc;
}

/**
 * Seal `password` to the machine. Refuses unless the machine's current key carries the admin's
 * signature, so a server that swapped the key gets nothing it can open.
 */
export async function sealWindowsPassword(
  host: HostInfo,
  key: AdminSigningKey,
  username: string,
  password: string,
  forceChange: boolean,
): Promise<WinDocPassword> {
  if ((await checkHostTrust(host, key)).state !== 'verified') {
    throw new Error("This machine's key isn't confirmed, so passwords can't be sent to it.");
  }
  const id = globalThis.crypto.randomUUID();
  const sealed = await sealHash(password, {
    hostId: host.id,
    agentPublicKey: host.agent_public_key,
    username,
    passwordId: id,
    label: WINDOWS_PASSWORD_LABEL,
  });
  return { id, sealed, force_change: forceChange };
}

/** Problems with a password for this machine (its policy is checked by Windows too), or null. */
export function windowsPasswordProblem(password: string, username: string, minLength: number): string | null {
  const length = [...password].length;
  if (length < minLength) return `Use at least ${minLength} characters.`;
  if (length > MAX_WINDOWS_PASSWORD) return `Use at most ${MAX_WINDOWS_PASSWORD} characters.`;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(password)) return 'The password can’t contain control characters.';
  if (username.length >= 3 && password.toLowerCase().includes(username.toLowerCase())) {
    return 'Windows refuses passwords that contain the account name.';
  }
  return null;
}

/** Problems with a new account name, or null. */
export function windowsUsernameProblem(
  name: string,
  current: WindowsDesiredState,
  inventory: WindowsInventory | null,
): string | null {
  if (!name) return 'Enter an account name.';
  if (!WIN_USERNAME_RE.test(name)) {
    return 'Use letters, digits, spaces, ".", "-" and "_" (up to 20), starting with a letter or digit and ending with a letter, digit, "-" or "_".';
  }
  if (WINDOWS_RESERVED_USERNAMES.has(name.toLowerCase())) return `${name} is a built-in Windows account.`;
  if (current.users.some((u) => same(u.name, name))) return `${name} is already managed on this machine.`;
  if (current.deleted.some((d) => same(d.name, name))) return `${name} is still being deleted. Try again shortly.`;
  if (current.groups.some((g) => same(g.name, name)) || inventory?.groups.some((g) => same(g.name, name))) {
    return `A group named ${name} exists; accounts and groups can’t share a name on Windows.`;
  }
  if (inventory?.users.some((u) => same(u.name, name))) {
    return `An account named ${name} already exists on the machine. Taking over existing accounts isn't supported yet.`;
  }
  return null;
}

/** Problems with a new group name, or null. */
export function windowsGroupNameProblem(
  name: string,
  current: WindowsDesiredState,
  inventory: WindowsInventory | null,
): string | null {
  if (!name) return 'Enter a group name.';
  if (!WIN_APP_GROUP_RE.test(name)) {
    return 'Use letters, digits, ".", "-" and "_" (up to 64, no spaces), starting with a letter or digit.';
  }
  if (BUILTIN_GROUPS.has(name.toLowerCase()) || inventory?.limits?.groups.some((g) => same(g, name))) {
    return `${name} is a built-in group.`;
  }
  if (current.groups.some((g) => same(g.name, name))) return `${name} is already managed on this machine.`;
  if (
    current.users.some((u) => same(u.name, name)) ||
    inventory?.groups.some((g) => same(g.name, name)) ||
    inventory?.users.some((u) => same(u.name, name))
  ) {
    return `A group or account named ${name} already exists on the machine.`;
  }
  return null;
}

/** Groups an account may be put in: the machine's allowed built-in groups, then the app's own. */
export function windowsGroupOptions(current: WindowsDesiredState, inventory: WindowsInventory | null): string[] {
  const allowed = (inventory?.limits?.groups ?? []).filter((g) => !IMPLICIT_GROUPS.has(g.toLowerCase()));
  return [...allowed, ...current.groups.map((g) => g.name)];
}

/** Whether a group can be picked: the app's own, or allowed and present on the machine. */
export function windowsGroupUsable(group: string, current: WindowsDesiredState, inventory: WindowsInventory | null) {
  if (current.groups.some((g) => same(g.name, group))) return true;
  return Boolean(
    inventory?.limits?.groups.some((g) => same(g, group)) && inventory.groups.some((g) => same(g.name, group)),
  );
}

/** Where a managed account stands on the machine, from its latest report. */
export function windowsSyncState(name: string, desired: WindowsDesiredState, detail: HostDetail): SyncState {
  const report = windowsReport(detail);
  if (!report || report.applied_generation < desired.generation) return { state: 'pending' };
  const results = report.results;
  const failure =
    results && !results.error && results.generation === report.applied_generation
      ? results.users.find((r) => same(r.name, name) && r.status === 'failed')
      : undefined;
  if (failure) return { state: 'failed', error: failure.error || 'Failed' };
  const drift = driftFor(report.inventory.drift?.users, name);
  if (drift?.length) return { state: 'drift', items: drift };
  const local = report.inventory.users.find((u) => same(u.name, name));
  if (!local) return { state: 'missing' };
  if (!local.managed) return { state: 'unconfirmed' };
  return { state: 'synced' };
}

/** Where a managed group stands on the machine. */
export function windowsGroupSyncState(name: string, desired: WindowsDesiredState, detail: HostDetail): SyncState {
  const report = windowsReport(detail);
  if (!report || report.applied_generation < desired.generation) return { state: 'pending' };
  const results = report.results;
  const failure =
    results && !results.error && results.generation === report.applied_generation
      ? results.groups?.find((r) => same(r.name, name) && r.status === 'failed')
      : undefined;
  if (failure) return { state: 'failed', error: failure.error || 'Failed' };
  const drift = driftFor(report.inventory.drift?.groups, name);
  if (drift?.length) return { state: 'drift', items: drift };
  const local = report.inventory.groups.find((g) => same(g.name, name));
  if (!local) return { state: 'missing' };
  if (!local.managed) return { state: 'unconfirmed' };
  return { state: 'synced' };
}

/** Set when the machine refused the latest document as a whole (bad signature, replay, ...). */
export function windowsDocumentError(desired: WindowsDesiredState, detail: HostDetail): string | null {
  const results = detail.report?.results;
  if (!results?.error) return null;
  return results.generation >= desired.generation ? results.error : null;
}

/** Make the machine match this account's settings again (re-creating it if it was deleted). */
export function reapplyWindowsUser(user: WinDocUser, desired: WindowsDesiredState): WinDocUser {
  return { ...user, reapply: desired.generation + 1 };
}

// --- Milestone W3: drift (W-14) and adoption (W-13) -------------------------------------------

/** Drift items reported under a name, which may differ from ours in case only. */
function driftFor(byName: Record<string, DriftItem[]> | undefined, name: string): DriftItem[] | undefined {
  if (!byName) return undefined;
  const key = Object.keys(byName).find((k) => same(k, name));
  return key === undefined ? undefined : byName[key];
}

/** Take the machine's values for the settings that drifted, then make the agent record them. */
export function acceptWindowsDrift(user: WinDocUser, items: DriftItem[], desired: WindowsDesiredState): WinDocUser {
  const next: WinDocUser = { ...user, reapply: desired.generation + 1 };
  // eslint-disable-next-line no-control-regex
  const text = (v: unknown) => (typeof v === 'string' ? v.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256) : '');
  for (const { field, actual } of items) {
    if (field === 'full_name') next.full_name = text(actual);
    else if (field === 'description') next.description = text(actual);
    else if (field === 'disabled' && typeof actual === 'boolean') next.disabled = actual;
    else if (field === 'admin' && typeof actual === 'boolean') next.admin = actual;
    else if (field === 'password_never_expires' && typeof actual === 'boolean') next.password_never_expires = actual;
    else if (field === 'expires') next.expires = typeof actual === 'string' ? actual : null;
    else if (field === 'groups' && Array.isArray(actual)) {
      next.groups = actual
        .filter((g): g is string => typeof g === 'string' && !IMPLICIT_GROUPS.has(g.toLowerCase()))
        .sort((a, b) => a.localeCompare(b));
    }
  }
  // "Must change" can't stay pending once the password is set never to expire.
  if (next.password_never_expires && next.password?.force_change) {
    next.password = { ...next.password, force_change: false };
  }
  return next;
}

/** Why an existing account can't be adopted, or null. */
export function windowsAdoptProblem(
  local: WindowsUser,
  desired: WindowsDesiredState,
  inventory: WindowsInventory | null,
): string | null {
  if (local.managed || desired.users.some((u) => same(u.name, local.name))) return 'Already managed here.';
  if (desired.deleted.some((d) => same(d.name, local.name))) return 'Being deleted.';
  if (local.builtin || local.rid < 1000) return 'Built-in accounts can’t be managed.';
  if (local.microsoft_account) return 'Signed in with a Microsoft account: its password is managed by Microsoft.';
  if (local.microsoft_account === null) return 'Windows won’t say whether this is a Microsoft account.';
  if (inventory?.limits?.protected.some((p) => same(p, local.name))) {
    return 'Protected on this machine (never_touch in agent.conf, or the account that enrolled it).';
  }
  if (!WIN_USERNAME_RE.test(local.name) || WINDOWS_RESERVED_USERNAMES.has(local.name.toLowerCase())) {
    return 'This account name can’t be managed (special characters).';
  }
  return null;
}

/** A document account describing an existing account as it is now, to adopt it. */
export function userFromWindowsMachine(
  local: WindowsUser,
  desired: WindowsDesiredState,
  inventory: WindowsInventory | null,
): WinDocUser {
  // eslint-disable-next-line no-control-regex
  const text = (v: string) => v.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 256);
  const manageable = windowsGroupOptions(desired, inventory).map((g) => g.toLowerCase());
  return {
    name: local.name,
    full_name: text(local.full_name),
    description: text(local.description),
    adopted: true,
    disabled: local.disabled,
    admin: local.admin,
    groups: local.groups.filter((g) => manageable.includes(g.toLowerCase())).sort((a, b) => a.localeCompare(b)),
    expires: local.expires,
    password_never_expires: local.password_never_expires,
    password: null,
    reapply: null,
  };
}
