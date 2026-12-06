import { PASSPHRASE_WORDLIST } from './wordlist';

export const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
export const NUMBERS = '0123456789';
export const SYMBOLS = '!@#$%^&*()_+-=[]{}|;:,.<>?';

export interface PasswordCategoryOptions {
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

export interface PwnedRangeEntry {
  suffix: string;
  count: number;
}

export function secureRandomInt(maxExclusive: number): number {
  if (!Number.isSafeInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
    throw new Error('Random upper bound must be between 1 and 2^32.');
  }
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  const buffer = new Uint32Array(1);
  do {
    crypto.getRandomValues(buffer);
  } while (buffer[0] >= limit);
  return buffer[0] % maxExclusive;
}

function randomCharacter(charset: string): string {
  return charset[secureRandomInt(charset.length)];
}

function secureShuffle<T>(items: T[]): T[] {
  for (let index = items.length - 1; index > 0; index -= 1) {
    const swapIndex = secureRandomInt(index + 1);
    [items[index], items[swapIndex]] = [items[swapIndex], items[index]];
  }
  return items;
}

export function passwordPoolSize(categories: PasswordCategoryOptions): number {
  let size = 0;
  if (categories.uppercase) size += UPPERCASE.length;
  if (categories.lowercase) size += LOWERCASE.length;
  if (categories.numbers) size += NUMBERS.length;
  if (categories.symbols) size += SYMBOLS.length;
  return size;
}

export function passwordEntropyBits(length: number, categories: PasswordCategoryOptions): number {
  const pool = passwordPoolSize(categories);
  if (pool <= 1 || length <= 0) return 0;
  return Number((length * Math.log2(pool)).toFixed(1));
}

export function passphraseEntropyBits(wordCount: number, includeNumber: boolean): number {
  const wordBits = wordCount * Math.log2(PASSPHRASE_WORDLIST.length);
  const numberBits = includeNumber ? Math.log2(100) : 0;
  return Number((wordBits + numberBits).toFixed(1));
}

export function generatePassword(length: number, categories: PasswordCategoryOptions): string {
  if (!Number.isInteger(length) || length < 1 || length > 1024) {
    throw new Error('Password length must be an integer between 1 and 1024.');
  }
  const selected = [
    categories.uppercase ? UPPERCASE : '',
    categories.lowercase ? LOWERCASE : '',
    categories.numbers ? NUMBERS : '',
    categories.symbols ? SYMBOLS : '',
  ].filter(Boolean);
  if (!selected.length) throw new Error('Select at least one character category.');
  if (length < selected.length) {
    throw new Error(`Password length must be at least ${selected.length} for the selected categories.`);
  }

  const combined = selected.join('');
  const characters = selected.map(randomCharacter);
  while (characters.length < length) characters.push(randomCharacter(combined));
  return secureShuffle(characters).join('');
}

export function generatePassphrase(
  wordCount: number,
  separator: string,
  capitalize: boolean,
  includeNumber: boolean
): string {
  if (!Number.isInteger(wordCount) || wordCount < 1 || wordCount > 32) {
    throw new Error('Passphrase word count must be an integer between 1 and 32.');
  }
  const words = Array.from({ length: wordCount }, () => {
    const word = PASSPHRASE_WORDLIST[secureRandomInt(PASSPHRASE_WORDLIST.length)];
    return capitalize ? `${word[0].toUpperCase()}${word.slice(1)}` : word;
  });
  if (includeNumber) words.push(String(secureRandomInt(100)).padStart(2, '0'));
  return secureShuffle(words).join(separator);
}

export async function sha1RangeParts(password: string) {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  return { prefix: hex.slice(0, 5), suffix: hex.slice(5) };
}

export function findPwnedSuffix(range: PwnedRangeEntry[], suffix: string): number {
  return range.find((entry) => entry.suffix === suffix)?.count ?? 0;
}

interface PwnedApiPayload {
  success?: boolean;
  message?: string;
  error?: string;
  provider?: string;
  hashPrefix?: string;
  range?: PwnedRangeEntry[];
}

export async function checkPwnedPassword(password: string, signal?: AbortSignal) {
  const { prefix, suffix } = await sha1RangeParts(password);
  const response = await fetch('/api/pwned-password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ hashPrefix: prefix }),
    signal,
  });
  let payload: PwnedApiPayload | null = null;
  try {
    payload = (await response.json()) as PwnedApiPayload;
  } catch {
    payload = null;
  }
  if (!response.ok || !payload?.success || !Array.isArray(payload.range)) {
    throw new Error(payload?.message || payload?.error || 'Pwned Passwords range lookup failed.');
  }
  const breachCount = findPwnedSuffix(payload.range, suffix);
  return {
    provider: payload.provider || 'Have I Been Pwned Pwned Passwords',
    hashPrefix: prefix,
    pwned: breachCount > 0,
    breachCount,
  };
}
