/**
 * Machine management cryptography (docs/linux-user-management.md, section 5).
 *
 * The admin signing key (ECDSA P-256) is created here and stored encrypted with the vault key,
 * so only this unlocked browser can use it. Agents pin its fingerprint at enrollment and will
 * only accept changes signed with it. The server only verifies signatures; it can't make them.
 */
import { ApiError, type HostInfo, type SigningKeyRecord } from './api';
import { decryptJson, encryptJson } from './crypto';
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
  putSigningKey: (body: { public_key: string; protected_private_key: string }) => Promise<SigningKeyRecord>;
}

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

/** Load and decrypt the admin signing key, or null if none was created yet. */
export async function loadSigningKey(api: SigningKeyStore, vaultKey: CryptoKey): Promise<AdminSigningKey | null> {
  let record: SigningKeyRecord;
  try {
    record = await api.getSigningKey();
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  let secret: SigningKeySecret;
  try {
    secret = await decryptJson<SigningKeySecret>(vaultKey, record.protected_private_key, SIGNING_KEY_AAD);
  } catch {
    throw new Error('Your signing key could not be decrypted. The account data may be corrupted.');
  }
  if (secret.spki !== record.public_key) {
    throw new Error(
      'The server returned a different signing key from the one in your vault. ' +
        'Do not add or confirm machines until the server has been checked.',
    );
  }
  return unlock(secret);
}

/** Create the admin signing key (once per account) and store it encrypted. */
export async function createSigningKey(api: SigningKeyStore, vaultKey: CryptoKey): Promise<AdminSigningKey> {
  const pair = await subtle.generateKey(ECDSA, true, ['sign', 'verify']);
  const secret: SigningKeySecret = {
    v: 1,
    pkcs8: b64encode(new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey))),
    spki: b64encode(new Uint8Array(await subtle.exportKey('spki', pair.publicKey))),
  };
  try {
    await api.putSigningKey({
      public_key: secret.spki,
      protected_private_key: await encryptJson(vaultKey, secret, SIGNING_KEY_AAD),
    });
  } catch (err) {
    // Another tab or device created one first: use that.
    if (err instanceof ApiError && err.status === 409) {
      const existing = await loadSigningKey(api, vaultKey);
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

export function enrollmentCommand(serverUrl: string, token: string, adminFingerprint: string): string {
  return `sudo pm-agent enroll --server ${serverUrl} --token ${token} --admin-key ${adminFingerprint}`;
}
