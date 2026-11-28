/**
 * SHA-512-crypt ("$6$"), the password hash format in /etc/shadow (Ulrich Drepper's specification,
 * https://www.akkadia.org/drepper/SHA-crypt.txt). The browser hashes a machine user's password,
 * so only the hash, sealed to that machine, ever leaves it (docs/linux-user-management.md, 5.4).
 *
 * The algorithm needs thousands of small SHA-512 digests in a row, so it uses the synchronous
 * SHA-512 below rather than awaiting WebCrypto once per round.
 */

const encoder = new TextEncoder();

// --- SHA-512 (FIPS 180-4) ------------------------------------------------------------------

/** First `count` primes. */
function primes(count: number): number[] {
  const found: number[] = [];
  for (let n = 2; found.length < count; n++) if (found.every((p) => n % p !== 0)) found.push(n);
  return found;
}

/** floor(n^(1/k)) for k = 2 or 3, by Newton's method from above. */
function iroot(n: bigint, k: 2n | 3n): bigint {
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / Number(k)) + 1);
  for (;;) {
    const y = ((k - 1n) * x + n / x ** (k - 1n)) / k;
    if (y >= x) return x;
    x = y;
  }
}

const MASK64 = (1n << 64n) - 1n;
// The constants are the first 64 fractional bits of square roots (initial hash) and cube roots
// (round constants) of the first primes. Derived, not typed in, so there is nothing to mistype.
const P = primes(80);
const H0 = P.slice(0, 8).map((p) => iroot(BigInt(p) << 128n, 2n) & MASK64);
const K = P.map((p) => iroot(BigInt(p) << 192n, 3n) & MASK64);
const hi32 = (v: bigint) => Number(v >> 32n) | 0;
const lo32 = (v: bigint) => Number(v & 0xffffffffn) | 0;
const IV = Int32Array.from(H0.flatMap((v) => [hi32(v), lo32(v)]));
const KH = Int32Array.from(K.map(hi32));
const KL = Int32Array.from(K.map(lo32));
const W = new Int32Array(160);
const TWO32 = 0x100000000;

// Rotate a 64-bit value (h, l) right by n bits (0 < n < 64, n !== 32): high and low words.
const rh = (h: number, l: number, n: number) =>
  n < 32 ? (h >>> n) | (l << (32 - n)) : (l >>> (n - 32)) | (h << (64 - n));
const rl = (h: number, l: number, n: number) =>
  n < 32 ? (l >>> n) | (h << (32 - n)) : (h >>> (n - 32)) | (l << (64 - n));

function compress(state: Int32Array, block: Uint8Array, offset: number): void {
  const view = new DataView(block.buffer, block.byteOffset + offset, 128);
  for (let i = 0; i < 32; i++) W[i] = view.getInt32(i * 4);
  for (let i = 16; i < 80; i++) {
    let h = W[2 * (i - 15)];
    let l = W[2 * (i - 15) + 1];
    const s0h = rh(h, l, 1) ^ rh(h, l, 8) ^ (h >>> 7);
    const s0l = rl(h, l, 1) ^ rl(h, l, 8) ^ ((l >>> 7) | (h << 25));
    h = W[2 * (i - 2)];
    l = W[2 * (i - 2) + 1];
    const s1h = rh(h, l, 19) ^ rh(h, l, 61) ^ (h >>> 6);
    const s1l = rl(h, l, 19) ^ rl(h, l, 61) ^ ((l >>> 6) | (h << 26));
    const lo = (s0l >>> 0) + (s1l >>> 0) + (W[2 * (i - 7) + 1] >>> 0) + (W[2 * (i - 16) + 1] >>> 0);
    W[2 * i] = s0h + s1h + W[2 * (i - 7)] + W[2 * (i - 16)] + Math.floor(lo / TWO32);
    W[2 * i + 1] = lo;
  }

  let [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl] = state;
  for (let i = 0; i < 80; i++) {
    const S1h = rh(eh, el, 14) ^ rh(eh, el, 18) ^ rh(eh, el, 41);
    const S1l = rl(eh, el, 14) ^ rl(eh, el, 18) ^ rl(eh, el, 41);
    const chH = (eh & fh) ^ (~eh & gh);
    const chL = (el & fl) ^ (~el & gl);
    const t1Sum = (hl >>> 0) + (S1l >>> 0) + (chL >>> 0) + (KL[i] >>> 0) + (W[2 * i + 1] >>> 0);
    const t1h = (hh + S1h + chH + KH[i] + W[2 * i] + Math.floor(t1Sum / TWO32)) | 0;
    const t1l = t1Sum >>> 0;

    const S0h = rh(ah, al, 28) ^ rh(ah, al, 34) ^ rh(ah, al, 39);
    const S0l = rl(ah, al, 28) ^ rl(ah, al, 34) ^ rl(ah, al, 39);
    const majH = (ah & bh) ^ (ah & ch) ^ (bh & ch);
    const majL = (al & bl) ^ (al & cl) ^ (bl & cl);
    const t2Sum = (S0l >>> 0) + (majL >>> 0);
    const t2h = (S0h + majH + Math.floor(t2Sum / TWO32)) | 0;
    const t2l = t2Sum >>> 0;

    hh = gh;
    hl = gl;
    gh = fh;
    gl = fl;
    fh = eh;
    fl = el;
    const eSum = (dl >>> 0) + t1l;
    eh = (dh + t1h + Math.floor(eSum / TWO32)) | 0;
    el = eSum | 0;
    dh = ch;
    dl = cl;
    ch = bh;
    cl = bl;
    bh = ah;
    bl = al;
    const aSum = t1l + t2l;
    ah = (t1h + t2h + Math.floor(aSum / TWO32)) | 0;
    al = aSum | 0;
  }

  const out = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
  for (let i = 0; i < 16; i += 2) {
    const lo = (state[i + 1] >>> 0) + (out[i + 1] >>> 0);
    state[i] = state[i] + out[i] + Math.floor(lo / TWO32);
    state[i + 1] = lo;
  }
}

/** SHA-512 of `data`, synchronously. */
export function sha512(data: Uint8Array): Uint8Array {
  const padded = new Uint8Array(Math.ceil((data.length + 17) / 128) * 128);
  padded.set(data);
  padded[data.length] = 0x80;
  const bits = data.length * 8;
  const tail = new DataView(padded.buffer, padded.length - 8);
  tail.setUint32(0, Math.floor(bits / TWO32));
  tail.setUint32(4, bits >>> 0);

  const state = IV.slice();
  for (let offset = 0; offset < padded.length; offset += 128) compress(state, padded, offset);
  const digest = new Uint8Array(64);
  const view = new DataView(digest.buffer);
  for (let i = 0; i < 16; i++) view.setInt32(i * 4, state[i]);
  return digest;
}

// --- SHA-512-crypt -------------------------------------------------------------------------

const ALPHABET = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const ROUNDS_DEFAULT = 5000;
const ROUNDS_MIN = 1000;
const ROUNDS_MAX = 999_999_999;
/** Rounds for new hashes: 10x the Linux default, still well under a second in a browser. */
export const HASH_ROUNDS = 50_000;

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** `source` repeated to exactly `length` bytes. */
function stretch(source: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += source.length) out.set(source.subarray(0, Math.min(source.length, length - i)), i);
  return out;
}

// Byte order of the final encoding (from the specification).
const ORDER: number[] = [];
for (let k = 0; k < 21; k++) {
  const t = [k, k + 21, k + 42];
  const r = k % 3; // (0,21,42), (22,43,1), (44,2,23), (3,24,45), ...
  ORDER.push(...t.slice(r), ...t.slice(0, r));
}

function encode(c: Uint8Array): string {
  let out = '';
  const put = (w: number, n: number) => {
    for (let i = 0; i < n; i++, w >>>= 6) out += ALPHABET[w & 0x3f];
  };
  for (let i = 0; i < ORDER.length; i += 3) put((c[ORDER[i]] << 16) | (c[ORDER[i + 1]] << 8) | c[ORDER[i + 2]], 4);
  put(c[63], 2);
  return out;
}

/**
 * Hash `password` with a crypt(3) setting such as "$6$salt" or "$6$rounds=50000$salt". Same output
 * as glibc's crypt(), which is what chpasswd and PAM use.
 */
export function sha512crypt(password: string, setting: string): string {
  const match = /^\$6\$(?:rounds=(\d+)\$)?([^$]*)/.exec(setting);
  if (!match) throw new Error('Not a SHA-512-crypt setting');
  const custom = match[1] !== undefined;
  const rounds = custom ? Math.min(ROUNDS_MAX, Math.max(ROUNDS_MIN, Number(match[1]))) : ROUNDS_DEFAULT;
  const saltText = match[2].slice(0, 16);
  const pw = encoder.encode(password);
  const salt = encoder.encode(saltText);

  const b = sha512(concat(pw, salt, pw));
  const aParts = [pw, salt, stretch(b, pw.length)];
  for (let n = pw.length; n > 0; n >>= 1) aParts.push(n & 1 ? b : pw);
  const a = sha512(concat(...aParts));

  const pSeq = stretch(sha512(stretch(pw, pw.length * pw.length)), pw.length);
  const sSeq = stretch(sha512(stretch(salt, salt.length * (16 + a[0]))), salt.length);

  let c = a;
  for (let i = 0; i < rounds; i++) {
    const parts = [i & 1 ? pSeq : c];
    if (i % 3) parts.push(sSeq);
    if (i % 7) parts.push(pSeq);
    parts.push(i & 1 ? c : pSeq);
    c = sha512(concat(...parts));
  }
  return `$6$${custom ? `rounds=${rounds}$` : ''}${saltText}$${encode(c)}`;
}

/** 16 random characters from the crypt alphabet (96 bits). */
export function newCryptSalt(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (x) => ALPHABET[x & 0x3f]).join(''); // 256 is a multiple of 64: no bias
}

/** A new /etc/shadow hash for `password`. */
export function hashPassword(password: string): string {
  return sha512crypt(password, `$6$rounds=${HASH_ROUNDS}$${newCryptSalt()}`);
}
