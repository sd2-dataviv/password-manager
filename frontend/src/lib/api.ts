export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export interface Account {
  email: string;
  kdf_salt: string;
  kdf_iterations: number;
  protected_vault_key: string;
}

export interface SessionResponse {
  token: string;
  idle_timeout_seconds: number;
  account: Account;
}

export interface EncryptedItem {
  id: string;
  data: string;
  revision: number;
  created_at: string;
  updated_at: string;
  /** Platform mode: given to this user by that admin; read-only for the user. */
  assigned_by?: string | null;
}

/** What the signed-in user may do. The server checks again on every request. */
export type Role = 'owner' | 'admin' | 'user';

export interface AdminUser {
  id: string;
  email: string;
  role: 'admin' | 'user';
  item_count: number;
  assigned_count: number;
  created_at: string;
}

export interface AdminItem extends EncryptedItem {
  assigned_ref?: string | null;
}

export interface AdminVault {
  user: AdminUser;
  /** base64 raw AES-256 key of that user's vault. */
  vault_key: string;
  items: AdminItem[];
}

export interface AssignedCopy {
  user_id: string;
  email: string;
  item_id: string;
  revision: number;
}

export interface SigningKeyRecord {
  public_key: string;
  fingerprint: string;
  protected_private_key: string;
  /** Platform mode: the private key is encrypted with a key from the admins' signing passphrase. */
  kdf_salt?: string | null;
  kdf_iterations?: number | null;
  created_at: string;
}

export interface SigningKeyUpload {
  public_key: string;
  protected_private_key: string;
  kdf_salt?: string;
  kdf_iterations?: number;
}

export interface EnrollmentToken {
  id: string;
  name: string;
  expires_at: string;
  used_at: string | null;
  host_id: string | null;
}

export interface HostInfo {
  id: string;
  name: string;
  hostname: string;
  /** Fixed at enrollment. */
  platform: 'linux' | 'windows';
  os_name: string;
  os_version: string;
  agent_version: string;
  agent_public_key: string;
  agent_key_fingerprint: string;
  trust_signature: string | null;
  trusted_at: string | null;
  applied_generation: number;
  /** Latest generation published to the machine; ahead of applied_generation while it catches up. */
  desired_generation: number;
  enrolled_at: string;
  last_seen_at: string;
  last_seen_ip: string | null;
  online: boolean;
  user_count: number | null;
  /** Overall status (agent 0.4+); null until the machine has reported. */
  sync?: 'synced' | 'pending' | 'failed' | 'drift' | 'refused' | null;
}

export interface InventoryUser {
  name: string;
  uid: number;
  gecos: string;
  home: string;
  shell: string;
  groups: string[];
  locked: boolean;
  password_set: boolean;
  account_expires: string | null;
  password_max_days: number | null;
  /** Agent 0.4+. */
  password_warn_days?: number | null;
  ssh_key_count: number | null;
  /** Public keys found (agent 0.4+), so the user can be adopted with them; null if unknown. */
  ssh_keys?: string[] | null;
  /** Created by the app (and so changeable by it). */
  managed: boolean;
}

export interface InventoryGroup {
  name: string;
  gid: number;
  members: string[];
  /** Created by the app. */
  managed: boolean;
}

/** What the machine's /etc/pm-agent/agent.conf allows (agent 0.3+). */
export interface AgentLimits {
  groups: string[];
  /** Allowed shells that are installed. */
  shells: string[];
  /** never_touch: users the app may not adopt (agent 0.4+). */
  protected?: string[];
}

export type DriftField =
  | 'exists'
  | 'uid'
  | 'gid'
  | 'gecos'
  | 'shell'
  | 'locked'
  | 'expires'
  | 'max_days'
  | 'warn_days'
  | 'sudo'
  | 'groups'
  | 'ssh_keys'
  // Windows (agent 0.7+)
  | 'sid'
  | 'full_name'
  | 'description'
  | 'disabled'
  | 'password_never_expires'
  | 'admin';

/** One setting that no longer matches what the agent applied (FR-15). */
export interface DriftItem {
  field: DriftField;
  expected: unknown;
  actual: unknown;
}

export interface InventoryDrift {
  users: Record<string, DriftItem[]>;
  groups: Record<string, DriftItem[]>;
}

export interface UserResult {
  name: string;
  status: 'applied' | 'failed';
  error?: string | null;
}

/** How the machine got on with one generation. `error` means it refused the whole document. */
export interface ApplyResults {
  generation: number;
  error?: string | null;
  users: UserResult[];
  groups?: UserResult[];
}

export interface HostReport {
  received_at: string;
  applied_generation: number;
  inventory: {
    users: InventoryUser[];
    groups?: InventoryGroup[];
    limits?: AgentLimits | null;
    drift?: InventoryDrift | null;
  };
  results: ApplyResults | null;
}

/** A local account on a Windows machine, as its agent reports it. */
export interface WindowsUser {
  name: string;
  sid: string;
  /** Below 1000 for built-in accounts (Administrator is 500). */
  rid: number;
  full_name: string;
  description: string;
  disabled: boolean;
  locked_out: boolean;
  /** Member of Administrators. */
  admin: boolean;
  /** English names for built-in groups. */
  groups: string[];
  /** First day the account no longer works. */
  expires: string | null;
  password_never_expires: boolean;
  password_required: boolean;
  must_change_password: boolean;
  password_last_set: string | null;
  last_logon: string | null;
  /** Signed in with a Microsoft account; null if unknown. */
  microsoft_account: boolean | null;
  builtin: boolean;
  managed: boolean;
}

export interface WindowsGroup {
  name: string;
  sid: string;
  builtin: boolean;
  members: string[];
  managed: boolean;
  /** What this Windows calls a built-in group, when it isn't the English name. */
  local_name?: string | null;
}

export interface WindowsInventory {
  os: 'windows';
  /** EditionID, e.g. "Professional", or "Core" for Home. */
  edition: string;
  /** False on Home editions. */
  remote_desktop: boolean;
  users: WindowsUser[];
  groups: WindowsGroup[];
  policy: { min_length: number; max_age_days: number | null; min_age_days: number; history: number };
  limits?: { groups: string[]; protected: string[] } | null;
  /** Reported by agent 0.7+: only accounts and groups with drift are listed. */
  drift?: InventoryDrift | null;
}

export interface HostStateRecord {
  generation: number;
  /** The exact JSON text that was signed. */
  document: string;
  signature: string;
  created_at: string;
}

export interface HostDetail extends HostInfo {
  report: HostReport | null;
}

export interface WindowsHostReport extends Omit<HostReport, 'inventory'> {
  inventory: WindowsInventory;
}

export interface AuditEvent {
  id: number;
  occurred_at: string;
  actor: string;
  /** Which admin (platform mode has several). */
  actor_email?: string | null;
  action: string;
  host_id: string | null;
  host_name: string | null;
  target: string | null;
  outcome: string;
  details: Record<string, unknown>;
  request_id: string | null;
  ip: string | null;
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  body?: unknown;
  token?: string;
}

function errorMessage(data: unknown, status: number): string {
  const detail = (data as { detail?: unknown } | null)?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && typeof detail[0]?.msg === 'string') return `Invalid request: ${detail[0].msg}`;
  if (status >= 500) return 'The server ran into a problem. Please try again.';
  return `Request failed (${status})`;
}

async function request<T>(path: string, { method = 'GET', body, token }: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
    });
  } catch {
    throw new ApiError('Cannot reach the server. Is the backend running?', 0);
  }

  if (response.status === 204) return undefined as T;
  const data: unknown = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(errorMessage(data, response.status), response.status);
  return data as T;
}

export interface PlatformAccountResponse {
  idle_timeout_seconds: number;
  email: string;
  /** base64 raw AES-256 key, held by the server in platform mode. */
  vault_key: string;
  role: 'admin' | 'user';
}

export interface PlatformSessionResponse extends PlatformAccountResponse {
  token: string;
}

export interface AuthMode {
  /** WorkflowHub accounts sign in (no master password). */
  platform: boolean;
  /** WorkflowHub's sign-in gate is in front of the app, so a platform token is always at hand. */
  gate: boolean;
}

export const authApi = {
  authMode: () =>
    request<{ sso_enabled?: boolean; platform?: boolean }>('/api/auth/platform-config').then(
      (r): AuthMode => ({ platform: r?.platform === true || r?.sso_enabled === true, gate: r?.sso_enabled === true }),
      (err): AuthMode => {
        if (err instanceof ApiError && err.status === 404) return { platform: false, gate: false }; // password mode
        throw err;
      },
    ),
  platformSession: (token: string) =>
    request<PlatformSessionResponse>('/api/auth/platform-session', { method: 'POST', body: { token } }),
  /** Without the gate: the user's WorkflowHub email and password, checked by WorkflowHub. */
  platformLogin: (email: string, password: string) =>
    request<PlatformSessionResponse>('/api/auth/platform-login', { method: 'POST', body: { email, password } }),
  /** Continue an app session after a reload. */
  platformResume: (token: string) => request<PlatformAccountResponse>('/api/auth/platform-session', { token }),
  prelogin: (email: string) =>
    request<{ kdf_salt: string; kdf_iterations: number }>('/api/auth/prelogin', { method: 'POST', body: { email } }),
  register: (body: {
    email: string;
    kdf_salt: string;
    kdf_iterations: number;
    auth_key: string;
    protected_vault_key: string;
  }) => request<SessionResponse>('/api/auth/register', { method: 'POST', body }),
  login: (body: { email: string; auth_key: string }) =>
    request<SessionResponse>('/api/auth/login', { method: 'POST', body }),
};

/** Authenticated API bound to a session token. Any 401 triggers `onUnauthorized` (vault lock). */
export function createVaultApi(token: string, onUnauthorized: () => void) {
  async function call<T>(path: string, options: Omit<RequestOptions, 'token'> = {}): Promise<T> {
    try {
      return await request<T>(path, { ...options, token });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onUnauthorized();
      throw err;
    }
  }

  return {
    me: () => call<{ email: string; idle_timeout_seconds: number }>('/api/auth/me'),
    logout: () => call<void>('/api/auth/logout', { method: 'POST' }),
    changePassword: (body: {
      current_auth_key: string;
      new_kdf_salt: string;
      new_kdf_iterations: number;
      new_auth_key: string;
      new_protected_vault_key: string;
    }) => call<void>('/api/auth/change-password', { method: 'POST', body }),
    listItems: () => call<EncryptedItem[]>('/api/vault/items'),
    createItem: (id: string, data: string) =>
      call<EncryptedItem>('/api/vault/items', { method: 'POST', body: { id, data } }),
    updateItem: (id: string, data: string, revision: number) =>
      call<EncryptedItem>(`/api/vault/items/${id}`, { method: 'PUT', body: { data, revision } }),
    deleteItem: (id: string) => call<void>(`/api/vault/items/${id}`, { method: 'DELETE' }),

    // Platform mode, admins only: every user's vault and assigned passwords
    listUsers: () => call<AdminUser[]>('/api/admin/users'),
    openUserVault: (userId: string, purpose: 'view' | 'assign' = 'view') =>
      call<AdminVault>(`/api/admin/users/${userId}/vault?purpose=${purpose}`),
    createUserItem: (userId: string, body: { id: string; data: string; assigned: boolean; assigned_ref?: string }) =>
      call<AdminItem>(`/api/admin/users/${userId}/items`, { method: 'POST', body }),
    updateUserItem: (userId: string, itemId: string, body: { data: string; revision: number; assigned?: boolean }) =>
      call<AdminItem>(`/api/admin/users/${userId}/items/${itemId}`, { method: 'PUT', body }),
    deleteUserItem: (userId: string, itemId: string) =>
      call<void>(`/api/admin/users/${userId}/items/${itemId}`, { method: 'DELETE' }),
    findAssigned: (ref: string) => call<AssignedCopy[]>(`/api/admin/assigned?ref=${encodeURIComponent(ref)}`),

    // Machine management (password mode: every account; platform mode: admins)
    getSigningKey: () => call<SigningKeyRecord>('/api/signing-key'),
    putSigningKey: (body: SigningKeyUpload) => call<SigningKeyRecord>('/api/signing-key', { method: 'PUT', body }),
    createEnrollmentToken: (name: string) =>
      call<EnrollmentToken & { token: string }>('/api/hosts/enrollment-tokens', { method: 'POST', body: { name } }),
    getEnrollmentToken: (id: string) => call<EnrollmentToken>(`/api/hosts/enrollment-tokens/${id}`),
    listHosts: () => call<HostInfo[]>('/api/hosts'),
    getHost: (id: string) => call<HostDetail>(`/api/hosts/${id}`),
    trustHost: (id: string, signature: string) =>
      call<HostInfo>(`/api/hosts/${id}/trust`, { method: 'POST', body: { signature } }),
    getHostState: (id: string) => call<HostStateRecord>(`/api/hosts/${id}/state`),
    putHostState: (id: string, body: { generation: number; document: string; signature: string }) =>
      call<HostStateRecord>(`/api/hosts/${id}/state`, { method: 'PUT', body }),
    removeHost: (id: string) => call<void>(`/api/hosts/${id}`, { method: 'DELETE' }),
    listAudit: (params: { hostId?: string; before?: number; limit?: number } = {}) => {
      const q = new URLSearchParams();
      if (params.hostId) q.set('host_id', params.hostId);
      if (params.before) q.set('before', String(params.before));
      if (params.limit) q.set('limit', String(params.limit));
      const qs = q.toString();
      return call<AuditEvent[]>(`/api/audit${qs ? `?${qs}` : ''}`);
    },
  };
}

export type VaultApi = ReturnType<typeof createVaultApi>;
