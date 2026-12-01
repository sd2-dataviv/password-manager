import { describe, expect, it } from 'vitest';
import type { EncryptedItem } from './api';
import { generateVaultKey } from './crypto';
import { analyzeEntries, decryptItems, displayDomain, encryptEntry, safeHref, type LoginPayload, type VaultEntry } from './vault';

const payload = (over: Partial<LoginPayload> = {}): LoginPayload => ({
  title: 'Example',
  username: 'me',
  password: 'x',
  url: '',
  notes: '',
  favorite: false,
  passwordChangedAt: '2026-01-01T00:00:00Z',
  ...over,
});

const entry = (id: string, password: string): VaultEntry => ({
  ...payload({ password }),
  id,
  revision: 1,
  createdAt: '',
  updatedAt: '',
  assignedBy: null,
});

describe('safeHref', () => {
  it('allows http(s) and adds https to bare domains', () => {
    expect(safeHref('https://github.com/login')).toBe('https://github.com/login');
    expect(safeHref('example.com')).toBe('https://example.com/');
    expect(safeHref('http://intranet.local')).toBe('http://intranet.local/');
  });

  it('blocks dangerous schemes', () => {
    expect(safeHref('javascript:alert(1)')).toBeNull();
    expect(safeHref('data:text/html,hi')).toBeNull();
    expect(safeHref('')).toBeNull();
  });

  it('extracts a display domain', () => {
    expect(displayDomain('https://www.github.com/login')).toBe('github.com');
    expect(displayDomain('javascript:alert(1)')).toBe('');
  });
});

describe('analyzeEntries', () => {
  it('flags reused and weak passwords', () => {
    const health = analyzeEntries([
      entry('a', 'password'),
      entry('b', 'password'),
      entry('c', 'kX9#mQ2v!Tr0ub4dor&3zLp'),
    ]);
    expect(health.get('a')).toMatchObject({ reused: true, score: 0 });
    expect(health.get('b')?.reused).toBe(true);
    expect(health.get('c')).toMatchObject({ reused: false, score: 4 });
  });
});

describe('decryptItems', () => {
  it('decrypts valid items and counts failures', async () => {
    const key = await generateVaultKey();
    const good: EncryptedItem = {
      id: 'id-1',
      data: await encryptEntry(key, 'id-1', payload({ title: 'GitHub' })),
      revision: 3,
      created_at: 'c',
      updated_at: 'u',
    };
    // Valid ciphertext, but bound to a different id: must not decrypt.
    const swapped: EncryptedItem = { ...good, id: 'id-2' };
    const { entries, failed } = await decryptItems(key, [good, swapped]);
    expect(failed).toBe(1);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({ id: 'id-1', title: 'GitHub', revision: 3 });
  });
});
