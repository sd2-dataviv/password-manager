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
}

export interface SigningKeyRecord {
  public_key: string;
  fingerprint: string;
  protected_private_key: string;
  created_at: string;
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
  | 'ssh_keys';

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

export interface AuditEvent {
  id: number;
  occurred_at: string;
  actor: string;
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

export interface PlatformSessionResponse {
  token: string;
  idle_timeout_seconds: number;
  email: string;
  /** base64 raw AES-256 key, held by the server in platform mode. */
  vault_key: string;
}

export const authApi = {
  /** True when the server signs users in through WorkflowHub (no login form at all). */
  platformMode: () =>
    request<{ sso_enabled?: boolean }>('/api/auth/platform-config').then(
      (r) => r?.sso_enabled === true,
      (err) => {
        if (err instanceof ApiError && err.status === 404) return false; // password mode
        throw err;
      },
    ),
  platformSession: (token: string) =>
    request<PlatformSessionResponse>('/api/auth/platform-session', { method: 'POST', body: { token } }),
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

    // Machine management (password mode only)
    getSigningKey: () => call<SigningKeyRecord>('/api/signing-key'),
    putSigningKey: (body: { public_key: string; protected_private_key: string }) =>
      call<SigningKeyRecord>('/api/signing-key', { method: 'PUT', body }),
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
