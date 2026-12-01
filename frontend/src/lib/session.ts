import {
  ApiError,
  authApi,
  createVaultApi,
  type Account,
  type PlatformAccountResponse,
  type Role,
  type SessionResponse,
  type VaultApi,
} from './api';
import {
  DEFAULT_KDF_ITERATIONS,
  deriveMasterKeys,
  generateVaultKey,
  importVaultKey,
  newSalt,
  unwrapVaultKey,
  wrapVaultKey,
} from './crypto';
import { clearTokenFromUrl, platformToken } from './platformAuth';

export const MIN_MASTER_PASSWORD_LENGTH = 12;

/** An unlocked vault. Lives only in memory: reloading the page locks the vault. */
export interface UnlockedSession {
  token: string;
  account: Account;
  vaultKey: CryptoKey;
  idleTimeoutMs: number;
  /** Signed in through WorkflowHub: no master password, so no lock, unlock or password change. */
  platform: boolean;
  /** "owner" in password mode; "admin" or "user" in platform mode. */
  role: Role;
}

function toSession(response: SessionResponse, vaultKey: CryptoKey): UnlockedSession {
  return {
    token: response.token,
    account: response.account,
    vaultKey,
    idleTimeoutMs: response.idle_timeout_seconds * 1000,
    platform: false,
    role: 'owner',
  };
}

/** No platform token and no session to resume: ask for the WorkflowHub email and password. */
export class NotInPlatformError extends Error {}

// Without WorkflowHub's gate, a reloaded page has no platform token, so this tab keeps its app
// session token (never the platform token, which works for every WorkflowHub app). It ends with
// the tab, on sign-out, and when the server's idle or absolute session limit is reached.
const RESUME_KEY = 'pm.platformSession';

function savedSession(): string | null {
  try {
    return sessionStorage.getItem(RESUME_KEY);
  } catch {
    return null;
  }
}

function saveSession(token: string): void {
  try {
    sessionStorage.setItem(RESUME_KEY, token);
  } catch {
    // Storage blocked: a reload asks to sign in again.
  }
}

export function forgetPlatformSession(): void {
  try {
    sessionStorage.removeItem(RESUME_KEY);
  } catch {
    // Nothing was stored.
  }
}

async function toPlatformSession(token: string, response: PlatformAccountResponse): Promise<UnlockedSession> {
  const vaultKey = await importVaultKey(response.vault_key);
  const previous = savedSession();
  if (previous && previous !== token) {
    const replaced = createVaultApi(previous, () => {}); // end the session this one replaces
    replaced.logout().catch(() => {});
  }
  saveSession(token);
  return {
    token,
    // Platform users have no master password, so the key-derivation fields are unused.
    account: { email: response.email, kdf_salt: '', kdf_iterations: 0, protected_vault_key: '' },
    vaultKey,
    idleTimeoutMs: response.idle_timeout_seconds * 1000,
    platform: true,
    role: response.role === 'admin' ? 'admin' : 'user',
  };
}

/**
 * Platform mode, without a form: a fresh WorkflowHub token wins (it may be another person), then
 * this tab's saved session. The server supplies the vault key either way.
 */
export async function platformSignIn(): Promise<UnlockedSession> {
  const token = await platformToken();
  if (token) {
    try {
      const response = await authApi.platformSession(token);
      return await toPlatformSession(response.token, response);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) throw err; // expired: try the others
    } finally {
      clearTokenFromUrl();
    }
  }
  const saved = savedSession();
  if (saved) {
    try {
      return await toPlatformSession(saved, await authApi.platformResume(saved));
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) throw err;
      forgetPlatformSession();
    }
  }
  throw new NotInPlatformError('Sign in with your WorkflowHub account.');
}

/** Platform mode, opened directly: the user's WorkflowHub email and password. */
export async function platformPasswordSignIn(email: string, password: string): Promise<UnlockedSession> {
  const response = await authApi.platformLogin(normalizeEmail(email), password);
  return toPlatformSession(response.token, response);
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function registerAccount(email: string, password: string): Promise<UnlockedSession> {
  const salt = newSalt();
  const { authKey, kek } = await deriveMasterKeys(password, salt, DEFAULT_KDF_ITERATIONS);
  const vaultKey = await generateVaultKey();
  const response = await authApi.register({
    email: normalizeEmail(email),
    kdf_salt: salt,
    kdf_iterations: DEFAULT_KDF_ITERATIONS,
    auth_key: authKey,
    protected_vault_key: await wrapVaultKey(vaultKey, kek),
  });
  return toSession(response, vaultKey);
}

export async function unlockAccount(email: string, password: string): Promise<UnlockedSession> {
  const normalized = normalizeEmail(email);
  const { kdf_salt, kdf_iterations } = await authApi.prelogin(normalized);
  const { authKey, kek } = await deriveMasterKeys(password, kdf_salt, kdf_iterations);
  const response = await authApi.login({ email: normalized, auth_key: authKey });
  let vaultKey: CryptoKey;
  try {
    vaultKey = await unwrapVaultKey(response.account.protected_vault_key, kek);
  } catch {
    throw new Error('Signed in, but the vault key could not be decrypted. The account data may be corrupted.');
  }
  return toSession(response, vaultKey);
}

export class WrongPasswordError extends Error {}

/** Re-wraps the existing vault key under a new master password. Items do not need re-encrypting. */
export async function changeMasterPassword(
  api: VaultApi,
  account: Account,
  currentPassword: string,
  newPassword: string,
): Promise<Account> {
  const current = await deriveMasterKeys(currentPassword, account.kdf_salt, account.kdf_iterations);
  let vaultKey: CryptoKey;
  try {
    vaultKey = await unwrapVaultKey(account.protected_vault_key, current.kek);
  } catch {
    throw new WrongPasswordError('Current master password is incorrect');
  }

  const salt = newSalt();
  const next = await deriveMasterKeys(newPassword, salt, DEFAULT_KDF_ITERATIONS);
  const protectedVaultKey = await wrapVaultKey(vaultKey, next.kek);
  await api.changePassword({
    current_auth_key: current.authKey,
    new_kdf_salt: salt,
    new_kdf_iterations: DEFAULT_KDF_ITERATIONS,
    new_auth_key: next.authKey,
    new_protected_vault_key: protectedVaultKey,
  });
  return {
    ...account,
    kdf_salt: salt,
    kdf_iterations: DEFAULT_KDF_ITERATIONS,
    protected_vault_key: protectedVaultKey,
  };
}
