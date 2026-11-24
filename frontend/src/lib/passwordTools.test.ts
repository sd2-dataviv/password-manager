import { describe, expect, it } from 'vitest';
import { CHARSETS, estimateStrength, generatePassword, randomInt } from './passwordTools';

const base = { length: 24, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: false };

describe('generatePassword', () => {
  it('respects length and includes every selected character type', () => {
    for (let i = 0; i < 50; i++) {
      const pw = generatePassword(base);
      expect(pw).toHaveLength(24);
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/);
      expect([...pw].some((c) => CHARSETS.symbols.includes(c))).toBe(true);
    }
  });

  it('only uses selected sets', () => {
    const pw = generatePassword({ ...base, upper: false, symbols: false, length: 64 });
    expect(pw).toMatch(/^[a-z0-9]+$/);
  });

  it('can exclude ambiguous characters', () => {
    const pw = generatePassword({ ...base, length: 256, excludeAmbiguous: true });
    expect(pw).not.toMatch(/[Il1O0o]/);
  });

  it('validates options', () => {
    expect(() => generatePassword({ ...base, lower: false, upper: false, digits: false, symbols: false })).toThrow();
    expect(() => generatePassword({ ...base, length: 2 })).toThrow();
    expect(() => generatePassword({ ...base, length: 1000 })).toThrow();
  });

  it('does not repeat', () => {
    const seen = new Set(Array.from({ length: 200 }, () => generatePassword(base)));
    expect(seen.size).toBe(200);
  });
});

describe('randomInt', () => {
  it('stays in range and covers it', () => {
    const hits = new Set<number>();
    for (let i = 0; i < 2000; i++) {
      const n = randomInt(7);
      expect(n).toBeGreaterThanOrEqual(0);
      expect(n).toBeLessThan(7);
      hits.add(n);
    }
    expect(hits.size).toBe(7);
  });
});

describe('estimateStrength', () => {
  it('scores obvious passwords as very weak', () => {
    for (const pw of ['password', '123456', 'qwerty', 'Password123!', 'aaaaaaaa', 'abcdefgh']) {
      expect(estimateStrength(pw).score, pw).toBeLessThanOrEqual(1);
    }
  });

  it('scores long random passwords as very strong', () => {
    expect(estimateStrength(generatePassword(base)).score).toBe(4);
    expect(estimateStrength('Tr0ub4dor&3-xK9#mQ2v').score).toBeGreaterThanOrEqual(3);
  });

  it('handles empty input', () => {
    expect(estimateStrength('')).toMatchObject({ score: 0, bits: 0 });
  });
});
