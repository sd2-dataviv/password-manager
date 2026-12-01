/**
 * Client-side vault cryptography (Web Crypto API).
 *
 *   master password ──PBKDF2-SHA256 (600k)──► master key
 *   master key ──HKDF "pm:auth:v1"──► auth key   (sent to server, which stores an Argon2 hash of it)
 *   master key ──HKDF "pm:kek:v1"───► KEK        (never leaves the browser)
 *   KEK ──AES-GCM wrap──► random 256-bit vault key   (stored server-side as `protected_vault_key`)
 *   vault key ──AES-GCM──► each item, with the item id bound as associated data
 *
 * The server only ever sees the auth key, wrapped vault key and ciphertext.
 */
import { b64decode, b64encode, type Bytes } from './encoding';

export const DEFAULT_KDF_ITERATIONS = 600_000;

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const ENVELOPE_VERSION = 'v1';
const VAULT_KEY_AAD = encoder.encode('pm:vault-key:v1');
const AES = { name: 'AES-GCM', length: 256 } as const;

export interface MasterKeys {
  /** base64, 32 bytes. Proves knowledge of the master password to the server. */
  authKey: string;
  /** Key-encryption key used to wrap/unwrap the vault key. */
  kek: CryptoKey;
}

export function randomBytes(length: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function newSalt(): string {
  return b64encode(randomBytes(16));
}

function hkdfParams(info: string): HkdfParams {
  return { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(info) };
}

export async function deriveMasterKeys(password: string, saltB64: string, iterations: number): Promise<MasterKeys> {
  const passwordKey = await subtle.importKey('raw', encoder.encode(password.normalize('NFKC')), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const masterBits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64decode(saltB64), iterations },
    passwordKey,
    256,
  );
  const masterKey = await subtle.importKey('raw', masterBits, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const authBits = await subtle.deriveBits(hkdfParams('pm:auth:v1'), masterKey, 256);
  const kek = await subtle.deriveKey(hkdfParams('pm:kek:v1'), masterKey, AES, false, ['wrapKey', 'unwrapKey']);
  return { authKey: b64encode(new Uint8Array(authBits)), kek };
}

export function generateVaultKey(): Promise<CryptoKey> {
  // Extractable so it can be re-wrapped when the master password changes.
  return subtle.generateKey(AES, true, ['encrypt', 'decrypt']);
}

function pack(iv: Uint8Array, ciphertext: ArrayBuffer): string {
  return `${ENVELOPE_VERSION}.${b64encode(iv)}.${b64encode(new Uint8Array(ciphertext))}`;
}

function unpack(envelope: string): { iv: Bytes; ciphertext: Bytes } {
  const parts = envelope.split('.');
  if (parts.length !== 3 || parts[0] !== ENVELOPE_VERSION) throw new Error('Unsupported ciphertext format');
  return { iv: b64decode(parts[1]), ciphertext: b64decode(parts[2]) };
}

/**
 * A key from a passphrase (PBKDF2-SHA256), for encryptJson/decryptJson. Platform mode protects the
 * machine signing key with one, because there the server holds every vault key.
 */
export async function derivePassphraseKey(passphrase: string, saltB64: string, iterations: number): Promise<CryptoKey> {
  const base = await subtle.importKey('raw', encoder.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: b64decode(saltB64), iterations }, base, AES, false, [
    'encrypt',
    'decrypt',
  ]);
}

/** Platform mode: the server hands over the raw vault key. Imported non-extractable. */
export function importVaultKey(rawB64: string): Promise<CryptoKey> {
  return subtle.importKey('raw', b64decode(rawB64), AES, false, ['encrypt', 'decrypt']);
}

export async function wrapVaultKey(vaultKey: CryptoKey, kek: CryptoKey): Promise<string> {
  const iv = randomBytes(12);
  const wrapped = await subtle.wrapKey('raw', vaultKey, kek, { name: 'AES-GCM', iv, additionalData: VAULT_KEY_AAD });
  return pack(iv, wrapped);
}

export async function unwrapVaultKey(protectedKey: string, kek: CryptoKey): Promise<CryptoKey> {
  const { iv, ciphertext } = unpack(protectedKey);
  return subtle.unwrapKey(
    'raw',
    ciphertext,
    kek,
    { name: 'AES-GCM', iv, additionalData: VAULT_KEY_AAD },
    AES,
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptJson(key: CryptoKey, value: unknown, aad: string): Promise<string> {
  const iv = randomBytes(12);
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(aad) },
    key,
    encoder.encode(JSON.stringify(value)),
  );
  return pack(iv, ciphertext);
}

export async function decryptJson<T>(key: CryptoKey, envelope: string, aad: string): Promise<T> {
  const { iv, ciphertext } = unpack(envelope);
  const plaintext = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(aad) }, key, ciphertext);
  return JSON.parse(decoder.decode(plaintext)) as T;
}
