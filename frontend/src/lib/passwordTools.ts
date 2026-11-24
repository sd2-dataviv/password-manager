export const CHARSETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>/?~',
} as const;

const AMBIGUOUS = 'Il1O0o';

export interface GeneratorOptions {
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export const DEFAULT_GENERATOR_OPTIONS: GeneratorOptions = {
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};

/** Uniform random integer in [0, max) using rejection sampling (no modulo bias). */
export function randomInt(max: number): number {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError('max out of range');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  let x: number;
  do {
    globalThis.crypto.getRandomValues(buf);
    x = buf[0];
  } while (x >= limit);
  return x % max;
}

export function generatePassword(options: GeneratorOptions = DEFAULT_GENERATOR_OPTIONS): string {
  const sets = (['lower', 'upper', 'digits', 'symbols'] as const)
    .filter((name) => options[name])
    .map((name) =>
      options.excludeAmbiguous
        ? [...CHARSETS[name]].filter((c) => !AMBIGUOUS.includes(c)).join('')
        : CHARSETS[name],
    );

  if (sets.length === 0) throw new RangeError('Select at least one character type');
  if (!Number.isInteger(options.length) || options.length < Math.max(4, sets.length) || options.length > 256) {
    throw new RangeError('Length must be between 4 and 256');
  }

  const all = sets.join('');
  // Guarantee at least one character from every selected set, then fill and shuffle.
  const chars = sets.map((set) => set[randomInt(set.length)]);
  while (chars.length < options.length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

const COMMON_PASSWORDS = new Set([
  'password', '123456', '12345678', '123456789', '1234567890', 'qwerty', 'abc123', 'letmein', 'welcome',
  'admin', 'iloveyou', 'monkey', 'dragon', '111111', '123123', 'password1', 'qwerty123', 'football',
  'baseball', 'sunshine', 'princess', '000000', 'master', 'shadow', 'trustno1', 'passw0rd',
]);
const COMMON_FRAGMENTS = ['password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', '123456'];

function hasSequence(value: string, run = 4): boolean {
  let up = 1;
  let down = 1;
  for (let i = 1; i < value.length; i++) {
    const d = value.charCodeAt(i) - value.charCodeAt(i - 1);
    up = d === 1 ? up + 1 : 1;
    down = d === -1 ? down + 1 : 1;
    if (up >= run || down >= run) return true;
  }
  return false;
}

export type StrengthScore = 0 | 1 | 2 | 3 | 4;
export const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;

export interface Strength {
  score: StrengthScore;
  label: (typeof STRENGTH_LABELS)[number];
  bits: number;
}

/** Rough entropy-based estimate. Good for nudging users; not a cracking-time guarantee. */
export function estimateStrength(password: string): Strength {
  const chars = [...password];
  if (chars.length === 0) return { score: 0, label: STRENGTH_LABELS[0], bits: 0 };

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;

  let bits = chars.length * Math.log2(pool);
  const uniqueRatio = new Set(chars).size / chars.length;
  if (uniqueRatio < 0.6) bits *= uniqueRatio / 0.6;
  if (/(.)\1\1/.test(password)) bits -= 10;
  if (hasSequence(password)) bits -= 10;

  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) bits = Math.min(bits, 5);
  else if (COMMON_FRAGMENTS.some((f) => lower.includes(f))) bits = Math.min(bits, 25);

  bits = Math.max(0, Math.round(bits));
  const score: StrengthScore = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, label: STRENGTH_LABELS[score], bits };
}
