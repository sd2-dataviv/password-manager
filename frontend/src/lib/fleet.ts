/**
 * Machine management cryptography (docs/linux-user-management.md, section 5).
 *
 * The admin signing key (ECDSA P-256) is created here and stored encrypted: with the vault key in
 * password mode, so only this unlocked browser can use it; in platform mode, where the server holds
 * every vault key, with a key from the admins' signing passphrase instead. Agents pin its
 * fingerprint at enrollment and will only accept changes signed with it. The server only
 * verifies signatures; it can't make them.
 */
import {
  ApiError,
  type HostDetail,
  type HostInfo,
  type SigningKeyRecord,
  type SigningKeyUpload,
  type WindowsHostReport,
} from './api';
import { decryptJson, DEFAULT_KDF_ITERATIONS, derivePassphraseKey, encryptJson, newSalt } from './crypto';
import { b64decode, b64encode } from './encoding';

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGN = { name: 'ECDSA', hash: 'SHA-256' } as const;
const SIGNING_KEY_AAD = 'pm:signing-key:v1';

export interface AdminSigningKey {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  /** base64 DER SubjectPublicKeyInfo, as pinned by agents. */
  spki: string;
  fingerprint: string;
}

/** Encrypted with the vault key. Contains the public key too, so the server can't swap it. */
interface SigningKeySecret {
  v: 1;
  pkcs8: string;
  spki: string;
}

export interface SigningKeyStore {
  getSigningKey: () => Promise<SigningKeyRecord>;
  putSigningKey: (body: SigningKeyUpload) => Promise<SigningKeyRecord>;
}

/** What encrypts the signing key: the vault key, or a key from a passphrase (with its KDF settings). */
export interface KeyProtection {
  key: CryptoKey;
  kdf?: { salt: string; iterations: number };
}

/** Platform mode: a new passphrase, with a fresh salt. */
export async function passphraseProtection(passphrase: string): Promise<KeyProtection> {
  const salt = newSalt();
  const iterations = DEFAULT_KDF_ITERATIONS;
  return { key: await derivePassphraseKey(passphrase, salt, iterations), kdf: { salt, iterations } };
}

/** True when the stored key is protected by the signing passphrase (platform mode). */
export const needsPassphrase = (record: SigningKeyRecord) => Boolean(record.kdf_salt && record.kdf_iterations);

/** SSH-style fingerprint: SHA256:<unpadded base64 of SHA-256(DER SPKI)>. Same as the server and agent. */
export async function fingerprint(spkiB64: string): Promise<string> {
  const digest = await subtle.digest('SHA-256', b64decode(spkiB64));
  return `SHA256:${b64encode(new Uint8Array(digest)).replace(/=+$/, '')}`;
}

/** What the admin signs to confirm a machine's key. Must match backend/app/fleet_crypto.py. */
export function trustMessage(hostId: string, agentPublicKey: string): string {
  return `pm:host-trust:v1\n${hostId}\n${agentPublicKey}`;
}

export async function signText(key: AdminSigningKey, text: string): Promise<string> {
  const signature = await subtle.sign(SIGN, key.privateKey, encoder.encode(text));
  return b64encode(new Uint8Array(signature)); // raw r||s, 64 bytes
}

export async function verifyText(publicKey: CryptoKey, signatureB64: string, text: string): Promise<boolean> {
  try {
    return await subtle.verify(SIGN, publicKey, b64decode(signatureB64), encoder.encode(text));
  } catch {
    return false;
  }
}

export function importPublicKey(spkiB64: string): Promise<CryptoKey> {
  return subtle.importKey('spki', b64decode(spkiB64), ECDSA, true, ['verify']);
}

async function unlock(secret: SigningKeySecret): Promise<AdminSigningKey> {
  const privateKey = await subtle.importKey('pkcs8', b64decode(secret.pkcs8), ECDSA, false, ['sign']);
  const publicKey = await importPublicKey(secret.spki);
  const key = { privateKey, publicKey, spki: secret.spki, fingerprint: await fingerprint(secret.spki) };
  // The two halves must belong together, or every signature would be rejected by the agents.
  const probe = 'pm:signing-key-check';
  if (!(await verifyText(publicKey, await signText(key, probe), probe))) {
    throw new Error('Your signing key in the vault is damaged.');
  }
  return key;
}

/** The stored signing key, still encrypted, or null if none was created yet. */
export async function fetchSigningKey(api: SigningKeyStore): Promise<SigningKeyRecord | null> {
  try {
    return await api.getSigningKey();
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

/** Decrypt a stored signing key with the key that protects it. */
export async function openSigningKey(
  record: SigningKeyRecord,
  protectingKey: CryptoKey,
  wrongKey = 'Your signing key could not be decrypted. The account data may be corrupted.',
): Promise<AdminSigningKey> {
  let secret: SigningKeySecret;
  try {
    secret = await decryptJson<SigningKeySecret>(protectingKey, record.protected_private_key, SIGNING_KEY_AAD);
  } catch {
    throw new Error(wrongKey);
  }
  if (secret.spki !== record.public_key) {
    throw new Error(
      'The server returned a different signing key from the one in your vault. ' +
        'Do not add or confirm machines until the server has been checked.',
    );
  }
  return unlock(secret);
}

/** Password mode: load and decrypt the admin signing key, or null if none was created yet. */
export async function loadSigningKey(api: SigningKeyStore, vaultKey: CryptoKey): Promise<AdminSigningKey | null> {
  const record = await fetchSigningKey(api);
  return record && openSigningKey(record, vaultKey);
}

/** Platform mode: unlock the shared signing key with the admins' passphrase. */
export async function unlockWithPassphrase(record: SigningKeyRecord, passphrase: string): Promise<AdminSigningKey> {
  if (!record.kdf_salt || !record.kdf_iterations) throw new Error('This signing key is not protected by a passphrase.');
  const key = await derivePassphraseKey(passphrase, record.kdf_salt, record.kdf_iterations);
  return openSigningKey(record, key, 'Wrong passphrase.');
}

/**
 * Create the admin signing key (once per account, or once for all admins in platform mode) and
 * store it encrypted with `protection` (the vault key, or see passphraseProtection).
 */
export async function createSigningKey(
  api: SigningKeyStore,
  protection: CryptoKey | KeyProtection,
): Promise<AdminSigningKey> {
  const { key: protectingKey, kdf }: KeyProtection = 'key' in protection ? protection : { key: protection };
  const pair = await subtle.generateKey(ECDSA, true, ['sign', 'verify']);
  const secret: SigningKeySecret = {
    v: 1,
    pkcs8: b64encode(new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey))),
    spki: b64encode(new Uint8Array(await subtle.exportKey('spki', pair.publicKey))),
  };
  try {
    await api.putSigningKey({
      public_key: secret.spki,
      protected_private_key: await encryptJson(protectingKey, secret, SIGNING_KEY_AAD),
      ...(kdf ? { kdf_salt: kdf.salt, kdf_iterations: kdf.iterations } : {}),
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      // Another admin chose a passphrase first: theirs is the one to use.
      if (kdf) throw new Error('Another admin has just set up the signing key. Unlock it with their passphrase.');
      // Another tab or device created one first: use that.
      const existing = await loadSigningKey(api, protectingKey);
      if (existing) return existing;
    }
    throw err;
  }
  return unlock(secret);
}

export type TrustState = 'pending' | 'verified' | 'tampered';

export interface HostTrust {
  state: TrustState;
  /** Computed here from the agent's public key; the server's copy is not relied on. */
  fingerprint: string;
}

/**
 * A machine is verified only if its current agent key carries the admin's signature, so a server
 * that swaps the key after the fingerprint was confirmed is detected.
 */
export async function checkHostTrust(host: HostInfo, key: AdminSigningKey): Promise<HostTrust> {
  const fp = await fingerprint(host.agent_public_key);
  if (!host.trusted_at || !host.trust_signature) return { state: 'pending', fingerprint: fp };
  const ok = await verifyText(key.publicKey, host.trust_signature, trustMessage(host.id, host.agent_public_key));
  return { state: ok ? 'verified' : 'tampered', fingerprint: fp };
}

export function normalizeFingerprint(text: string): string {
  const trimmed = text.trim().replace(/\s+/g, '');
  return /^sha256:/i.test(trimmed) ? `SHA256:${trimmed.slice(7)}` : `SHA256:${trimmed}`;
}

export type MachinePlatform = HostInfo['platform'];

/** The command an admin runs on the machine: in a terminal on Ubuntu, in an administrator PowerShell on Windows. */
export function enrollmentCommand(
  serverUrl: string,
  token: string,
  adminFingerprint: string,
  platform: MachinePlatform = 'linux',
): string {
  const args = `enroll --server ${serverUrl} --token ${token} --admin-key ${adminFingerprint}`;
  return platform === 'windows' ? `pm-agent ${args}` : `sudo pm-agent ${args}`;
}

export function startCommand(platform: MachinePlatform): string {
  return platform === 'windows' ? 'Start-Service pm-agent' : 'sudo systemctl enable --now pm-agent';
}

/** Windows 10 stopped getting security updates on 14 October 2025. */
export function windowsOutOfSupport(host: Pick<HostInfo, 'platform' | 'os_name'>): boolean {
  return host.platform === 'windows' && /^Windows 10\b/.test(host.os_name);
}

/** The report of a Windows machine, or null (not reported yet, or not Windows). */
export function windowsReport(detail: HostDetail | null): WindowsHostReport | null {
  const report = detail?.report;
  const inventory = report?.inventory as unknown as { os?: string } | undefined;
  return report && inventory?.os === 'windows' ? (report as unknown as WindowsHostReport) : null;
}
