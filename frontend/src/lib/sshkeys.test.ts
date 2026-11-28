import { describe, expect, it } from 'vitest';
import { b64decode, b64encode } from './encoding';
import { keyFingerprint, keyTypeLabel, parseKey, parseKeyList } from './sshkeys';

// Made by ssh-keygen on Ubuntu 24.04, with the fingerprints `ssh-keygen -l` printed.
const KEYS: [line: string, fingerprint: string, label: string][] = [
  [
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGfd9oEClgzOr6272/d5r2X2bUPVue02Y1aZhZRKiHeP ed25519@test',
    'SHA256:thzncDMwZNWDCiCgA4p8Kj61ujViMIlKvuNmdjGtWDc',
    'Ed25519',
  ],
  [
    'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOdRIo0Rn7lRz8XwsmtpFY7gqU/rwPHX8GkUFRnbx7YVhSnbIqDL+4Ii+qfaz1/3plY+pSAX2VrGKEuqkZHex9M= ecdsab256@test',
    'SHA256:l8/C5gEbNCIhbY8Y0Mfj6Mf9A3XlCKbEY3uTad+wKeY',
    'ECDSA 256',
  ],
  [
    'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJFs1xt96bZB6DnXENYx0shqp6FkunIub/25m/qWOpqrBSBWIWtwXggBpBGQc53fUS5obnsfesumR1yK75g0rkLlfw3oncBazwNob4g6Dvdyxk1WEigkasUMPdw7G4wb3Q== ecdsab384@test',
    'SHA256:jde6OsXwr2uM+FU0fkZsvT0RMereQib9Qujb5dpnIdE',
    'ECDSA 384',
  ],
  [
    'ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACt6hdbUhJCPW+xAh1PLUohXHOcbWNOPeu0tQu+WNhsKOAgRZONZ7z+0t6suHap7m8JldQ3TR+rggzNB+SSDlRo6wBET8oDGDevN4SxGDjB1PZhFu1k9785XR/2cB9iQCceaBOuk9FVARyoJLfqIAvvLb4TOCwnPW0nD20whWcmJV+KoA== ecdsab521@test',
    'SHA256:LfVnmMambYXARoNuE6CDuJKE7fx+Oxp0LBBtIm1vykQ',
    'ECDSA 521',
  ],
  [
    'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDV/8pz8gUUg5R/EH8YCbfZ+1iFcVj3GTZvMAZoZfRvJVjmMwHWdKk/DZ5A83y5yw4y671EEUt0RH2ssT2dNuNRb3s/OZOJ1qJAkFpGql3xLGls4eEPuBXheBHm6LB7rNvI0/W2MitUXFX3pM1R64/92gPy+i5M71fflU47v9yIPdadbR0IOYSaAvrR6T5q8WIs8bPsiRAB2vERpTzFfDedS36SbQPHZ39m7wedtLUDatLDx3uU9NI76DD1v15kw01MRflxrF0s2FH1AYK+4KWDjrw42lvC/15szzyorG3fg6lemVE/WXbDHMA/5zSCYaTFmNHPsZZ5b7hmlkcbwoW4207/MEaDmJbH9MED2wKpG0P4xTIuALwLZvI6EJiympqEfZBrm5r/6iP58oWDcBVHqiZGRPfx5wZXo73lFC9xuFYGI7g2JHrZ8kbqNgu+3fF4qYtLPClCf8GV4N1AMJsFC2qlp7JXbtNfBapnL8vmQSxbj9dEk4hPXU4ocFetQ2c= rsab3072@test',
    'SHA256:F/wgW7RCPPH9y/p2Al1ITxiBrs0iJD6WeZ5p0ZtHrMs',
    'RSA 3072',
  ],
];
const RSA_2048 =
  'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDSNLKlw/WDV0R1zeRGeKfkxL3Q/EzjP9lLdWsYlccjoNIVm8jXRgO+3IjdGnGkL9vIc+hf4pp0/+kkF3VXkgCALg+i/3nHzneD0XRxeYSm+ovrGtoyVDMR1WRD3xOSmwLah11s+eQT8MYiouolUh87zpcw65zpuouxYSAuCrUtwNgcSWNQvNqe30ZASmSBGxDwTq0FbJjsYUqqx+4JGaAujAk0wuSp0ewDk3q0nmvGXfL7AB9G9a2ud4gbzRD6RgQxMers/wjT+0ZocabvXzzTQFhUt71N82Q26mZLD7928cf7lHTM6Y9jHzWIFV+0f9ow4Ivd5jw8V6Z5p/o18mlX rsab2048@test';

describe('SSH keys', () => {
  it.each(KEYS)('accepts %s with the ssh-keygen fingerprint', async (line, fingerprint, label) => {
    const key = parseKey(`  ${line}  `);
    expect(key.line).toBe(line);
    expect(await keyFingerprint(key.blob)).toBe(fingerprint);
    expect(keyTypeLabel(key)).toBe(label);
  });

  it('rejects short RSA keys, options, other types and damaged keys', () => {
    const [good] = KEYS[0];
    const [type, blob] = good.split(' ');
    expect(() => parseKey(RSA_2048)).toThrow(/at least 3072 bits \(this one has 2048\)/);
    for (const bad of [
      `command="/bin/sh" ${good}`,
      `from="10.0.0.1" ${good}`,
      `ssh-rsa ${blob}`,
      `${type} ${blob.slice(0, -8)}`,
      `${type} ${b64encode(new Uint8Array([...b64decode(blob), 1]))}`,
      'ssh-dss AAAAB3NzaC1kc3M=',
      `${type}  ${blob}`,
      '',
    ]) {
      expect(() => parseKey(bad), bad).toThrow();
    }
  });

  it('checks a pasted list line by line', () => {
    const [ed] = KEYS[0];
    const [ec] = KEYS[1];
    const { keys, errors } = parseKeyList(
      `# my keys\n${ed}\n\n${RSA_2048}\n${ec}\n${ed.replace('ed25519@test', 'copy')}`,
    );
    expect(keys.map((k) => k.type)).toEqual(['ssh-ed25519', 'ecdsa-sha2-nistp256']);
    expect(errors).toEqual([
      'Line 4: RSA keys need at least 3072 bits (this one has 2048)',
      'Line 6: this key is listed twice',
    ]);
  });
});
