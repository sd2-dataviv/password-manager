import { describe, expect, it } from 'vitest';
import { HASH_ROUNDS, hashPassword, newCryptSalt, sha512, sha512crypt } from './sha512crypt';

// Produced by glibc crypt() on Ubuntu 24.04 (what chpasswd and PAM use). The first six are the
// examples from Drepper's specification.
const GLIBC: [password: string, setting: string, hash: string][] = [
  [
    'Hello world!',
    '$6$saltstring',
    '$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1',
  ],
  [
    'Hello world!',
    '$6$rounds=10000$saltstringsaltstring',
    '$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.',
  ],
  [
    'This is just a test',
    '$6$rounds=5000$toolongsaltstring',
    '$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0',
  ],
  [
    'a very much longer text to encrypt.  This one even stretches over morethan one line.',
    '$6$rounds=1400$anotherlongsaltstring',
    '$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1',
  ],
  [
    'we have a short salt string but not a short password',
    '$6$rounds=77777$short',
    '$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0',
  ],
  [
    'a short string',
    '$6$rounds=123456$asaltof16chars..',
    '$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1',
  ],
  [
    '',
    '$6$emptypass',
    '$6$emptypass$DXYxVq9JSp6Mz8bpkAaUo/UZNiHtY0ggnxxAlkd23qzUQMb2NYhljk/MJ3CxLfeSyhIScVhh98c4IKXN0msYr.',
  ],
  [
    'x'.repeat(64) + 'y'.repeat(70),
    '$6$long./Salt09AZ',
    '$6$long./Salt09AZ$sw6VAETevoqGm8bZ3CrcG1m3KPRyk1riR0igO.z0Zm3R8vo09pwIb8AU8LEUu/n2jwWuAFmCXW8WJ0DnPNB4y.',
  ],
  [
    'pässwörd-ünïcode-€',
    '$6$unicodeSalt',
    '$6$unicodeSalt$EHvOIj0RZY7RJ1rxeGCG4ywDdVvxUPuXAekD6IZijRISSomnnhph0Lb3liMYZYKMg4MikuolHoZsyK0oa7Ypl.',
  ],
];

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

describe('sha512', () => {
  it('matches WebCrypto for every padding boundary', async () => {
    for (const length of [0, 1, 3, 55, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 1000]) {
      const data = globalThis.crypto.getRandomValues(new Uint8Array(length));
      const expected = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-512', data));
      expect(hex(sha512(data)), `length ${length}`).toBe(hex(expected));
    }
  });

  it('matches the FIPS 180-4 example', () => {
    expect(hex(sha512(new TextEncoder().encode('abc')))).toBe(
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
        '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    );
  });
});

describe('sha512crypt', () => {
  it.each(GLIBC)('matches glibc for %j with %s', (password, setting, hash) => {
    expect(sha512crypt(password, setting)).toBe(hash);
  });

  it('accepts its own output as the setting (how a hash is checked)', () => {
    const [, , hash] = GLIBC[0];
    expect(sha512crypt('Hello world!', hash)).toBe(hash);
  });

  it('makes hashes the agent accepts, with a fresh salt each time', () => {
    const agentPattern = /^\$6\$(rounds=[1-9][0-9]{3,8}\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$/; // agent/pm_agent/seal.py
    const a = hashPassword('Correct-horse-battery-42');
    const b = hashPassword('Correct-horse-battery-42');
    expect(a).toMatch(agentPattern);
    expect(a.startsWith(`$6$rounds=${HASH_ROUNDS}$`)).toBe(true);
    expect(a).not.toBe(b);
    expect(sha512crypt('Correct-horse-battery-42', a)).toBe(a);
    expect(newCryptSalt()).toMatch(/^[./A-Za-z0-9]{16}$/);
  });
});
