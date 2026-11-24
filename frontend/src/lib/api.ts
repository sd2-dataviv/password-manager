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
  };
}

export type VaultApi = ReturnType<typeof createVaultApi>;
