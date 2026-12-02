/**
 * Sealing a password to one machine (docs/linux-user-management.md 5.4, windows-user-management.md 5.1):
 *
 *   v1.<ephemeral ECDH P-256 public key (DER SPKI)>.<12-byte IV>.<AES-256-GCM ciphertext>
 *
 *   key = HKDF-SHA256(ECDH(ephemeral, agent key), salt = 32 zero bytes, info = "<label>\n<host id>")
 *   AAD = "<label>\n<host id>\n<username>\n<password id>"
 *
 * Ubuntu machines get a SHA-512-crypt hash (label "pm:seal:v1"); Windows can only set a password,
 * so Windows machines get the password itself (label "pm:seal:winpw:v1"). The labels keep one from
 * ever being accepted as the other. Only that machine's agent can open it, and only for that user
 * and password id, so the server (which stores and relays it) learns nothing. Must match
 * agent/pm_agent/seal.py.
 */
import { b64decode, b64encode } from './encoding';

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;

export interface SealTarget {
  hostId: string;
  /** base64 DER SPKI of the agent key. Only pass a key whose trust signature was verified. */
  agentPublicKey: string;
  username: string;
  passwordId: string;
  /** What is sealed: an Ubuntu password hash (the default) or a Windows password. */
  label?: SealLabel;
}

export const HASH_LABEL = 'pm:seal:v1';
export const WINDOWS_PASSWORD_LABEL = 'pm:seal:winpw:v1';
export type SealLabel = typeof HASH_LABEL | typeof WINDOWS_PASSWORD_LABEL;

const info = (hostId: string, label: SealLabel) => encoder.encode(`${label}\n${hostId}`);
const aad = (t: Omit<SealTarget, 'agentPublicKey'>) =>
  encoder.encode(`${t.label ?? HASH_LABEL}\n${t.hostId}\n${t.username}\n${t.passwordId}`);

async function aesKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  hostId: string,
  label: SealLabel,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const shared = await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: info(hostId, label) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/** Seal `value` (a hash, or a Windows password) so only that machine can open it. */
export async function sealHash(value: string, target: SealTarget): Promise<string> {
  const agentKey = await subtle.importKey('spki', b64decode(target.agentPublicKey), ECDH, false, []);
  const ephemeral = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const key = await aesKey(ephemeral.privateKey, agentKey, target.hostId, target.label ?? HASH_LABEL, 'encrypt');
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad(target) },
    key,
    encoder.encode(value),
  );
  const spki = await subtle.exportKey('spki', ephemeral.publicKey);
  return ['v1', b64encode(new Uint8Array(spki)), b64encode(iv), b64encode(new Uint8Array(ciphertext))].join('.');
}

/** The agent's side; used by tests to check the format. */
export async function openHash(
  sealed: string,
  agentPrivateKey: CryptoKey,
  target: Omit<SealTarget, 'agentPublicKey'>,
): Promise<string> {
  const [version, spki, iv, ciphertext] = sealed.split('.');
  if (version !== 'v1' || ciphertext === undefined) throw new Error('unsupported sealed hash format');
  const ephemeral = await subtle.importKey('spki', b64decode(spki), ECDH, false, []);
  const key = await aesKey(agentPrivateKey, ephemeral, target.hostId, target.label ?? HASH_LABEL, 'decrypt');
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(iv), additionalData: aad(target) },
    key,
    b64decode(ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}
