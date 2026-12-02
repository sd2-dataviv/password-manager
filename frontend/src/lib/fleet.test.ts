import { describe, expect, it } from 'vitest';
import { ApiError, type HostInfo, type SigningKeyRecord, type SigningKeyUpload } from './api';
import { generateVaultKey } from './crypto';
import {
  checkHostTrust,
  createSigningKey,
  enrollmentCommand,
  fingerprint,
  importPublicKey,
  loadSigningKey,
  needsPassphrase,
  normalizeFingerprint,
  passphraseProtection,
  unlockWithPassphrase,
  signText,
  startCommand,
  trustMessage,
  verifyText,
  windowsOutOfSupport,
  windowsReport,
  type SigningKeyStore,
} from './fleet';

// Produced by the backend (Python `cryptography`) with a fixed key: proves the browser, server
// and agent agree on fingerprints and on the raw r||s signature format.
const VECTOR = {
  spki: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZ1aOlX6JB+u8Gthge9YkEnr6yGr+IKt5aH9k/AW3A67T5CKVZ9IoJTMUYuomIr5MuJ4AB8nezncjJtZGVNMemg==',
  fingerprint: 'SHA256:75uMOIJC6gqlXX/doNm4xuL/e0HNYY++t5kb5i9f/qo',
  hostId: '8f0c2a5e-0000-4000-8000-000000000001',
  signature: 'hCTl4yQv3ZDWjuWhpfnmEIK4zu90b1zmLf9ZE1h9s9prPg5AAYHRxvK2hPnrf4L2HgBzsQ4RCyRtnZ4RtQzuEA==',
};

function memoryStore(): SigningKeyStore & { record: SigningKeyRecord | null } {
  const store = {
    record: null as SigningKeyRecord | null,
    async getSigningKey() {
      if (!store.record) throw new ApiError('No signing key yet', 404);
      return store.record;
    },
    async putSigningKey(body: SigningKeyUpload) {
      if (store.record) throw new ApiError('A signing key already exists', 409);
      store.record = { ...body, fingerprint: await fingerprint(body.public_key), created_at: new Date().toISOString() };
      return store.record;
    },
  };
  return store;
}

function host(overrides: Partial<HostInfo> = {}): HostInfo {
  return {
    id: VECTOR.hostId,
    name: 'web-01',
    hostname: 'web-01',
    platform: 'linux',
    os_name: 'Ubuntu',
    os_version: '24.04',
    agent_version: '0.1.0',
    agent_public_key: VECTOR.spki,
    agent_key_fingerprint: VECTOR.fingerprint,
    trust_signature: null,
    trusted_at: null,
    applied_generation: 0,
    desired_generation: 0,
    enrolled_at: '2026-11-28T00:00:00Z',
    last_seen_at: '2026-11-28T00:00:00Z',
    last_seen_ip: null,
    online: true,
    user_count: null,
    ...overrides,
  };
}

describe('cross-implementation vectors', () => {
  it('computes the same fingerprint as the server and agent', async () => {
    expect(await fingerprint(VECTOR.spki)).toBe(VECTOR.fingerprint);
  });

  it('verifies a signature made by the server-side library', async () => {
    const key = await importPublicKey(VECTOR.spki);
    const message = trustMessage(VECTOR.hostId, VECTOR.spki);
    expect(await verifyText(key, VECTOR.signature, message)).toBe(true);
    expect(await verifyText(key, VECTOR.signature, message + 'x')).toBe(false);
  });
});

describe('admin signing key', () => {
  it('is created once, stored encrypted, and loads back', async () => {
    const vaultKey = await generateVaultKey();
    const store = memoryStore();
    expect(await loadSigningKey(store, vaultKey)).toBeNull();

    const created = await createSigningKey(store, vaultKey);
    expect(created.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(created.privateKey.extractable).toBe(false);
    expect(store.record?.protected_private_key).not.toContain(created.spki);

    const loaded = await loadSigningKey(store, vaultKey);
    expect(loaded?.fingerprint).toBe(created.fingerprint);
    const sig = await signText(created, 'hello');
    expect(await verifyText(loaded!.publicKey, sig, 'hello')).toBe(true);
  });

  it('in platform mode is protected by the admins’ passphrase, not the vault key', async () => {
    const store = memoryStore();
    const created = await createSigningKey(store, await passphraseProtection('correct horse battery staple'));
    const record = store.record!;
    expect(needsPassphrase(record)).toBe(true);
    expect(record.kdf_iterations).toBe(600_000);

    const unlocked = await unlockWithPassphrase(record, 'correct horse battery staple');
    expect(unlocked.fingerprint).toBe(created.fingerprint);
    await expect(unlockWithPassphrase(record, 'correct horse battery stapler')).rejects.toThrow('Wrong passphrase.');
    // A vault key (which the server holds in platform mode) does not open it.
    await expect(loadSigningKey(store, await generateVaultKey())).rejects.toThrow(/could not be decrypted/);
    // Another admin who set up a key at the same moment is told to use the first one.
    await expect(createSigningKey(store, await passphraseProtection('another passphrase!!'))).rejects.toThrow(
      /Unlock it with their passphrase/,
    );
  });

  it('uses the existing key when another tab created one first', async () => {
    const vaultKey = await generateVaultKey();
    const store = memoryStore();
    const first = await createSigningKey(store, vaultKey);
    const second = await createSigningKey(store, vaultKey);
    expect(second.fingerprint).toBe(first.fingerprint);
  });

  it('refuses a public key swapped by the server', async () => {
    const vaultKey = await generateVaultKey();
    const store = memoryStore();
    await createSigningKey(store, vaultKey);
    store.record = { ...store.record!, public_key: VECTOR.spki };
    await expect(loadSigningKey(store, vaultKey)).rejects.toThrow(/different signing key/);
  });

  it('cannot be decrypted with another vault key', async () => {
    const store = memoryStore();
    await createSigningKey(store, await generateVaultKey());
    await expect(loadSigningKey(store, await generateVaultKey())).rejects.toThrow(/could not be decrypted/);
  });
});

describe('machine trust', () => {
  it('is pending, then verified once signed', async () => {
    const key = await createSigningKey(memoryStore(), await generateVaultKey());
    expect(await checkHostTrust(host(), key)).toEqual({ state: 'pending', fingerprint: VECTOR.fingerprint });

    const signature = await signText(key, trustMessage(VECTOR.hostId, VECTOR.spki));
    const trusted = host({ trusted_at: '2026-11-28T00:00:00Z', trust_signature: signature });
    expect((await checkHostTrust(trusted, key)).state).toBe('verified');
  });

  it('detects an agent key replaced after it was confirmed', async () => {
    const key = await createSigningKey(memoryStore(), await generateVaultKey());
    const signature = await signText(key, trustMessage(VECTOR.hostId, VECTOR.spki));
    const swapped = host({ trusted_at: 'x', trust_signature: signature, agent_public_key: key.spki });
    const result = await checkHostTrust(swapped, key);
    expect(result.state).toBe('tampered');
    expect(result.fingerprint).toBe(key.fingerprint); // computed locally, not taken from the server
  });
});

describe('helpers', () => {
  it('normalizes pasted fingerprints', () => {
    expect(normalizeFingerprint('  SHA256:abc ')).toBe('SHA256:abc');
    expect(normalizeFingerprint('sha256:abc')).toBe('SHA256:abc');
    expect(normalizeFingerprint('abc')).toBe('SHA256:abc');
  });

  it('builds the enrollment command', () => {
    expect(enrollmentCommand('https://vault.example.com', 'pme_x', 'SHA256:y')).toBe(
      'sudo pm-agent enroll --server https://vault.example.com --token pme_x --admin-key SHA256:y',
    );
    expect(enrollmentCommand('https://vault.example.com', 'pme_x', 'SHA256:y', 'windows')).toBe(
      'pm-agent enroll --server https://vault.example.com --token pme_x --admin-key SHA256:y',
    );
    expect(startCommand('linux')).toBe('sudo systemctl enable --now pm-agent');
    expect(startCommand('windows')).toBe('Start-Service pm-agent');
  });

  it('flags Windows 10, which no longer gets security updates', () => {
    expect(windowsOutOfSupport(host({ platform: 'windows', os_name: 'Windows 10 Pro' }))).toBe(true);
    expect(windowsOutOfSupport(host({ platform: 'windows', os_name: 'Windows 11 Pro' }))).toBe(false);
    expect(windowsOutOfSupport(host({ platform: 'windows', os_name: 'Windows 100' }))).toBe(false);
    expect(windowsOutOfSupport(host({ os_name: 'Windows 10 Pro' }))).toBe(false);
  });

  it('reads a Windows report only from a Windows inventory', () => {
    const base = { received_at: '2026-12-02T00:00:00Z', applied_generation: 0, results: null };
    const windows = { os: 'windows', users: [], groups: [], edition: 'Core', remote_desktop: false };
    expect(windowsReport(null)).toBeNull();
    expect(windowsReport({ ...host(), report: null })).toBeNull();
    expect(windowsReport({ ...host(), report: { ...base, inventory: { users: [] } } })).toBeNull();
    const detail = { ...host({ platform: 'windows' }), report: { ...base, inventory: windows as never } };
    expect(windowsReport(detail)?.inventory.edition).toBe('Core');
  });
});
