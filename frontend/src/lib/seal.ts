/**
 * Sealing a password hash to one machine (docs/linux-user-management.md, 5.4):
 *
 *   v1.<ephemeral ECDH P-256 public key (DER SPKI)>.<12-byte IV>.<AES-256-GCM ciphertext>
 *
 *   key = HKDF-SHA256(ECDH(ephemeral, agent key), salt = 32 zero bytes, info = "pm:seal:v1\n<host id>")
 *   AAD = "pm:seal:v1\n<host id>\n<username>\n<password id>"
 *
 * Only that machine's agent can open it, and only for that user and password id, so the server
 * (which stores and relays it) learns nothing. Must match agent/pm_agent/seal.py.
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
}

const info = (hostId: string) => encoder.encode(`pm:seal:v1\n${hostId}`);
const aad = (t: Omit<SealTarget, 'agentPublicKey'>) =>
  encoder.encode(`pm:seal:v1\n${t.hostId}\n${t.username}\n${t.passwordId}`);

async function aesKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  hostId: string,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const shared = await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: info(hostId) },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export async function sealHash(hash: string, target: SealTarget): Promise<string> {
  const agentKey = await subtle.importKey('spki', b64decode(target.agentPublicKey), ECDH, false, []);
  const ephemeral = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const key = await aesKey(ephemeral.privateKey, agentKey, target.hostId, 'encrypt');
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad(target) },
    key,
    encoder.encode(hash),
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
  const key = await aesKey(agentPrivateKey, ephemeral, target.hostId, 'decrypt');
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(iv), additionalData: aad(target) },
    key,
    b64decode(ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}
