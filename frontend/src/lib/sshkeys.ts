/**
 * SSH public keys (FR-10): the same checks the agent makes (agent/pm_agent/sshkeys.py), so a bad
 * key is caught while typing rather than reported back by the machine.
 */
import { b64decode, b64encode } from './encoding';

export const MAX_KEYS = 100;
export const MIN_RSA_BITS = 3072;
const MAX_KEY_LENGTH = 16_384;
const TYPES = new Set([
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
]);
// "<type> <base64> [comment]": no options such as command= or from=.
// eslint-disable-next-line no-control-regex
const LINE_RE = /^([a-z0-9@.-]+) ([A-Za-z0-9+/]+={0,2})(?: ([^\x00-\x1f\x7f]*))?$/;

export interface ParsedKey {
  /** The line as it will be written (surrounding whitespace removed). */
  line: string;
  type: string;
  comment: string;
  blob: Uint8Array;
  /** RSA modulus size, or the curve size. */
  bits: number;
}

function readString(blob: Uint8Array, offset: number): [Uint8Array, number] {
  if (offset + 4 > blob.length) throw new Error('key data is truncated');
  const length = new DataView(blob.buffer, blob.byteOffset + offset, 4).getUint32(0);
  const end = offset + 4 + length;
  if (end > blob.length) throw new Error('key data is truncated');
  return [blob.subarray(offset + 4, end), end];
}

const ascii = (b: Uint8Array) => String.fromCharCode(...b);

function bitLength(n: Uint8Array): number {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i === n.length) return 0;
  return (n.length - i - 1) * 8 + (32 - Math.clz32(n[i]));
}

/** Parse and check one key line; throws an Error with a readable message. */
export function parseKey(text: string): ParsedKey {
  const line = text.trim();
  if (line.length > MAX_KEY_LENGTH) throw new Error('key is too long');
  const match = LINE_RE.exec(line);
  if (!match) throw new Error('expected "<type> <key> [comment]" on one line, without options');
  const [, type, data, comment = ''] = match;
  if (!TYPES.has(type)) throw new Error(`key type ${type} is not allowed`);
  let blob: Uint8Array;
  try {
    blob = b64decode(data);
  } catch {
    throw new Error('key data is not valid base64');
  }
  let [inner, offset] = readString(blob, 0);
  if (ascii(inner) !== type) throw new Error('key data does not match its type');
  let bits: number;
  if (type === 'ssh-rsa') {
    [, offset] = readString(blob, offset); // exponent
    let modulus: Uint8Array;
    [modulus, offset] = readString(blob, offset);
    bits = bitLength(modulus);
    if (bits < MIN_RSA_BITS) throw new Error(`RSA keys need at least ${MIN_RSA_BITS} bits (this one has ${bits})`);
  } else if (type === 'ssh-ed25519' || type === 'sk-ssh-ed25519@openssh.com') {
    let point: Uint8Array;
    [point, offset] = readString(blob, offset);
    if (point.length !== 32) throw new Error('ed25519 key has the wrong length');
    if (type.startsWith('sk-')) [, offset] = readString(blob, offset);
    bits = 256;
  } else {
    let curve: Uint8Array;
    [curve, offset] = readString(blob, offset);
    const expected = type.split('-').at(-1)!.split('@')[0];
    if (ascii(curve) !== expected) throw new Error('key curve does not match its type');
    [, offset] = readString(blob, offset);
    if (type.startsWith('sk-')) [, offset] = readString(blob, offset);
    bits = Number(expected.replace('nistp', ''));
  }
  if (offset !== blob.length) throw new Error('key data has trailing bytes');
  return { line, type, comment, blob, bits };
}

/** SHA256 fingerprint, as `ssh-keygen -l` shows it. */
export async function keyFingerprint(blob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', blob as Uint8Array<ArrayBuffer>));
  return `SHA256:${b64encode(digest).replace(/=+$/, '')}`;
}

export interface KeyListCheck {
  keys: ParsedKey[];
  /** One message per bad line, e.g. "Line 2: RSA keys need at least 3072 bits". */
  errors: string[];
}

/** Check pasted keys, one per line; blank lines and # comments are skipped. */
export function parseKeyList(text: string): KeyListCheck {
  const keys: ParsedKey[] = [];
  const errors: string[] = [];
  const seen = new Set<string>();
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    try {
      const key = parseKey(line);
      const id = b64encode(key.blob);
      if (seen.has(id)) throw new Error('this key is listed twice');
      seen.add(id);
      keys.push(key);
    } catch (err) {
      errors.push(`Line ${i + 1}: ${err instanceof Error ? err.message : 'invalid key'}`);
    }
  });
  if (keys.length > MAX_KEYS) errors.push(`At most ${MAX_KEYS} keys per user.`);
  return { keys, errors };
}

/** Short display name for a key type. */
export function keyTypeLabel(key: ParsedKey): string {
  if (key.type === 'ssh-rsa') return `RSA ${key.bits}`;
  if (key.type.includes('ed25519')) return key.type.startsWith('sk-') ? 'Ed25519 (security key)' : 'Ed25519';
  return key.type.startsWith('sk-') ? `ECDSA ${key.bits} (security key)` : `ECDSA ${key.bits}`;
}
