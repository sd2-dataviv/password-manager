import { describe, expect, it } from 'vitest';
import { b64decode } from './encoding';
import { HASH_LABEL, openHash, sealHash, WINDOWS_PASSWORD_LABEL } from './seal';

// Sealed by the agent's Python code (pm_agent.seal.seal_hash) for a throwaway test key. The
// reverse direction (sealed here, opened by the agent) is agent/tests/test_document_seal.py.
const PYTHON = {
  pkcs8:
    'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkqZk4hxBB4l2ilEjv2aWxX11U3GEQUfY/Ubdu84m+oahRANCAARupDKzSeIluQb52UK76wK7Cj3BTh5W+tIjUVYJzzYewYyqTMh7osMi1VPOnofxTuzokq8jPgSRRh3sNMUQr9o3',
  spki: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbqQys0niJbkG+dlCu+sCuwo9wU4eVvrSI1FWCc82HsGMqkzIe6LDItVTzp6H8U7s6JKvIz4EkUYd7DTFEK/aNw==',
  hostId: '8f0c2a5e-0000-4000-8000-000000000001',
  username: 'alice',
  passwordId: '3b241101-e2bb-4255-8caf-4136c566a962',
  hash: '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1',
  sealed:
    'v1.MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAL1QEdbWiEQstpjn1mY/YUliP2IFsgHFpVG8YYbqeoi7ND5s9CNqRPD8YGAa/aYQxdfd3wUaX+mhbnqGlG2Rng==.d6ppo0pqKc1sU7LX.VYvbbwo81FQ7guz1jJRRVAJNnTx2lpsc0qW2GULtd5FOt6BtEwv9/Ljyk2ex1+X9mKhzMRdPFORJ0CaYBtzDCld/2qXnsSD/a/E98qirwRP2+CYLA/Dke7FOkxRzceUhnpIGjtbZcA8vuiNtfGpG+om2SVo=',
};

const agentKey = () =>
  globalThis.crypto.subtle.importKey('pkcs8', b64decode(PYTHON.pkcs8), { name: 'ECDH', namedCurve: 'P-256' }, false, [
    'deriveBits',
  ]);

const target = { hostId: PYTHON.hostId, username: PYTHON.username, passwordId: PYTHON.passwordId };

describe('seal', () => {
  it('opens a hash sealed by the agent code', async () => {
    expect(await openHash(PYTHON.sealed, await agentKey(), target)).toBe(PYTHON.hash);
  });

  it('round-trips with a fresh ephemeral key and IV each time', async () => {
    const a = await sealHash(PYTHON.hash, { ...target, agentPublicKey: PYTHON.spki });
    const b = await sealHash(PYTHON.hash, { ...target, agentPublicKey: PYTHON.spki });
    expect(a).not.toBe(b);
    expect(a).toMatch(/^v1\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$/);
    expect(await openHash(a, await agentKey(), target)).toBe(PYTHON.hash);
  });

  it.each([
    ['machine', { hostId: '00000000-0000-4000-8000-000000000000' }],
    ['user', { username: 'mallory' }],
    ['password id', { passwordId: '00000000-0000-4000-8000-000000000000' }],
  ])('is bound to the %s', async (_what, change) => {
    await expect(openHash(PYTHON.sealed, await agentKey(), { ...target, ...change })).rejects.toThrow();
  });

  // Windows machines get the password itself, under its own label.
  const WINDOWS = {
    username: 'Priya',
    password: 'Pässwörd-✓ 123',
    sealed:
      'v1.MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6nfP8gIkF1OVLjvtRsDqXSSWs0hM835srAul/5xQSOUg6fsCLzINgbnuT1vJTRtWNtpP9OmknfKI46uE8FcIoA==.AV3b3ajOwrhINwyR.8HCWKMCXWOGAOl2npStt8TalvIvLWu2WaT0zrMNHHMN6vw==',
  };
  const windowsTarget = { ...target, username: WINDOWS.username, label: WINDOWS_PASSWORD_LABEL } as const;

  it('opens a Windows password sealed by the agent code', async () => {
    expect(await openHash(WINDOWS.sealed, await agentKey(), windowsTarget)).toBe(WINDOWS.password);
  });

  it('never opens a Windows password as a hash, or the other way round', async () => {
    await expect(openHash(WINDOWS.sealed, await agentKey(), { ...windowsTarget, label: HASH_LABEL })).rejects.toThrow();
    await expect(
      openHash(PYTHON.sealed, await agentKey(), { ...target, label: WINDOWS_PASSWORD_LABEL }),
    ).rejects.toThrow();
    const sealed = await sealHash(WINDOWS.password, { ...windowsTarget, agentPublicKey: PYTHON.spki });
    expect(await openHash(sealed, await agentKey(), windowsTarget)).toBe(WINDOWS.password);
  });
});
