import { describe, expect, it } from 'vitest';
import {
  decryptJson,
  deriveMasterKeys,
  encryptJson,
  generateVaultKey,
  importVaultKey,
  newSalt,
  unwrapVaultKey,
  wrapVaultKey,
} from './crypto';

// Low iteration count keeps tests fast; production uses DEFAULT_KDF_ITERATIONS.
const ITER = 1_000;

describe('deriveMasterKeys', () => {
  it('is deterministic for the same password and salt', async () => {
    const salt = newSalt();
    const a = await deriveMasterKeys('correct horse battery staple', salt, ITER);
    const b = await deriveMasterKeys('correct horse battery staple', salt, ITER);
    expect(a.authKey).toBe(b.authKey);
    expect(atob(a.authKey)).toHaveLength(32);
  });

  it('changes with the password or the salt', async () => {
    const salt = newSalt();
    const base = await deriveMasterKeys('password-one-123', salt, ITER);
    const otherPw = await deriveMasterKeys('password-two-123', salt, ITER);
    const otherSalt = await deriveMasterKeys('password-one-123', newSalt(), ITER);
    expect(otherPw.authKey).not.toBe(base.authKey);
    expect(otherSalt.authKey).not.toBe(base.authKey);
  });

  it('produces a server-format salt and auth key', async () => {
    const salt = newSalt();
    expect(salt).toMatch(/^[A-Za-z0-9+/]{22}==$/);
    const { authKey } = await deriveMasterKeys('pw', salt, ITER);
    expect(authKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
  });
});

describe('vault key wrapping', () => {
  it('round-trips with the right password and fails with the wrong one', async () => {
    const salt = newSalt();
    const { kek } = await deriveMasterKeys('right password!', salt, ITER);
    const vaultKey = await generateVaultKey();
    const wrapped = await wrapVaultKey(vaultKey, kek);
    expect(wrapped).toMatch(/^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$/);

    const unwrapped = await unwrapVaultKey(wrapped, kek);
    const ct = await encryptJson(vaultKey, { hello: 'world' }, 'aad');
    expect(await decryptJson(unwrapped, ct, 'aad')).toEqual({ hello: 'world' });

    const { kek: wrongKek } = await deriveMasterKeys('wrong password!', salt, ITER);
    await expect(unwrapVaultKey(wrapped, wrongKek)).rejects.toThrow();
  });
});

describe('item encryption', () => {
  it('round-trips JSON and uses a fresh IV each time', async () => {
    const key = await generateVaultKey();
    const value = { title: 'GitHub', password: 'p@ss w0rd ✓' };
    const a = await encryptJson(key, value, 'item-1');
    const b = await encryptJson(key, value, 'item-1');
    expect(a).not.toBe(b);
    expect(a).not.toContain('GitHub');
    expect(await decryptJson(key, a, 'item-1')).toEqual(value);
  });

  it('rejects ciphertext moved to a different item (AAD mismatch)', async () => {
    const key = await generateVaultKey();
    const ct = await encryptJson(key, { secret: 1 }, 'item-1');
    await expect(decryptJson(key, ct, 'item-2')).rejects.toThrow();
  });

  it('rejects tampered ciphertext', async () => {
    const key = await generateVaultKey();
    const [v, iv, data] = (await encryptJson(key, { secret: 1 }, 'x')).split('.');
    const bytes = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
    bytes[0] ^= 0xff;
    const tampered = `${v}.${iv}.${btoa(String.fromCharCode(...bytes))}`;
    await expect(decryptJson(key, tampered, 'x')).rejects.toThrow();
  });

  it('rejects data under a different key', async () => {
    const ct = await encryptJson(await generateVaultKey(), { secret: 1 }, 'x');
    await expect(decryptJson(await generateVaultKey(), ct, 'x')).rejects.toThrow();
  });
});

describe('importVaultKey (platform mode)', () => {
  it('imports a server-supplied raw key that encrypts and decrypts', async () => {
    const raw = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const key = await importVaultKey(raw);
    const again = await importVaultKey(raw);
    const envelope = await encryptJson(key, { secret: 'hunter2' }, 'pm:item:v1:x');
    expect(await decryptJson(again, envelope, 'pm:item:v1:x')).toEqual({ secret: 'hunter2' });
    expect(key.extractable).toBe(false);
  });
});
