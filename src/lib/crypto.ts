import type {
  EncryptedVaultPayload,
  PasswordOptions,
  PasswordStrengthResult,
  StrengthTier,
  VaultEntry,
} from './types';

export const DEFAULT_PBKDF2_ITERATIONS = 310_000;
export const PIN_LENGTH = 4;

export function isValidPin(pin: string): boolean {
  return /^\d{4}$/.test(pin);
}

export function sanitizePinInput(raw: string): string {
  return raw.replace(/\D/g, '').slice(0, PIN_LENGTH);
}

export const DEFAULT_PASSWORD_OPTIONS: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  excludeAmbiguous: true,
};

const LOWERCASE_FULL = 'abcdefghijklmnopqrstuvwxyz';
const LOWERCASE_CLEAR = 'abcdefghjkmnpqrstuvwxyz';
const UPPERCASE_FULL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const UPPERCASE_CLEAR = 'ABCDEFGHJKMNPQRSTUVWXYZ';
const NUMBERS_FULL = '0123456789';
const NUMBERS_CLEAR = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}?';

function getCrypto(): Crypto {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API is unavailable in this environment.');
}

/**
 * Unbiased cryptographically secure random integer in [0, max).
 * Uses rejection sampling over 32-bit unsigned integers to eliminate modulo bias.
 */
export function secureRandomInt(max: number): number {
  if (!Number.isInteger(max) || max <= 0) {
    throw new Error('secureRandomInt requires a positive integer bound.');
  }
  const cryptoApi = getCrypto();
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % max);
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    cryptoApi.getRandomValues(buf);
    value = buf[0];
  } while (value > limit);
  return value % max;
}

export function generatePassword(options: PasswordOptions): string {
  const length = Math.max(8, Math.min(64, Math.floor(options.length)));
  const pools: string[] = [];

  if (options.lowercase) {
    pools.push(options.excludeAmbiguous ? LOWERCASE_CLEAR : LOWERCASE_FULL);
  }
  if (options.uppercase) {
    pools.push(options.excludeAmbiguous ? UPPERCASE_CLEAR : UPPERCASE_FULL);
  }
  if (options.numbers) {
    pools.push(options.excludeAmbiguous ? NUMBERS_CLEAR : NUMBERS_FULL);
  }
  if (options.symbols) {
    pools.push(SYMBOLS);
  }

  if (pools.length === 0) {
    pools.push(options.excludeAmbiguous ? LOWERCASE_CLEAR : LOWERCASE_FULL);
  }

  const combined = pools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each enabled character pool
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomInt(pool.length)]);
    }
  }

  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]);
  }

  // Cryptographic Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

export function analyzePasswordStrength(password: string): PasswordStrengthResult {
  if (!password) {
    return {
      entropyBits: 0,
      tier: 'weak',
      label: 'Empty',
      crackTime: 'Instant',
      poolSize: 0,
    };
  }

  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

  const entropyBits = Math.round(password.length * Math.log2(Math.max(poolSize, 1)));

  let tier: StrengthTier;
  let label: string;
  if (entropyBits < 45) {
    tier = 'weak';
    label = 'Weak';
  } else if (entropyBits < 65) {
    tier = 'fair';
    label = 'Fair';
  } else if (entropyBits < 96) {
    tier = 'strong';
    label = 'Strong';
  } else {
    tier = 'very-strong';
    label = 'Very Strong';
  }

  // Offline cracking speed assumption: 10^10 guesses/second (high-end GPU cluster)
  const seconds = Math.pow(2, entropyBits) / 1e10;
  const crackTime = formatCrackTime(seconds);

  return {
    entropyBits,
    tier,
    label,
    crackTime,
    poolSize,
  };
}

function formatCrackTime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds > 3.15e16) return 'Billions of years';
  if (seconds < 1) return 'Instant';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years < 1000) return `${Math.round(years)} years`;
  if (years < 1e6) return `${Math.round(years / 1000)}k years`;
  if (years < 1e9) return `${Math.round(years / 1e6)}M years`;
  return 'Billions of years';
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(
  pin: string,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const cryptoApi = getCrypto();
  const encoder = new TextEncoder();
  const keyMaterial = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(pin),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptVault(
  entries: VaultEntry[],
  pin: string,
  iterations = DEFAULT_PBKDF2_ITERATIONS,
): Promise<EncryptedVaultPayload> {
  if (!isValidPin(pin)) {
    throw new Error('PIN must be exactly 4 digits.');
  }

  const cryptoApi = getCrypto();
  const salt = cryptoApi.getRandomValues(new Uint8Array(16));
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(pin, salt, iterations);

  const plaintextBytes = new TextEncoder().encode(JSON.stringify(entries));
  const cipherBuffer = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plaintextBytes,
  );

  return {
    version: 1,
    algorithm: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
    updatedAt: new Date().toISOString(),
    entryCount: entries.length,
  };
}

export async function decryptVault(
  payload: EncryptedVaultPayload,
  pin: string,
): Promise<VaultEntry[]> {
  if (!isValidPin(pin)) {
    throw new Error('Enter a valid 4-digit PIN.');
  }

  const cryptoApi = getCrypto();
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const key = await deriveAesKey(pin, salt, payload.iterations);

  try {
    const plainBuffer = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      ciphertext as BufferSource,
    );
    const decoded = new TextDecoder().decode(plainBuffer);
    const parsed = JSON.parse(decoded);
    if (!Array.isArray(parsed)) {
      throw new Error('Corrupted vault format.');
    }
    return parsed as VaultEntry[];
  } catch {
    throw new Error('Incorrect 4-digit PIN or corrupted vault ciphertext.');
  }
}

export function findDuplicatePasswordIds(entries: VaultEntry[]): Set<string> {
  const map = new Map<string, string[]>();
  for (const entry of entries) {
    if (!entry.password) continue;
    const list = map.get(entry.password) ?? [];
    list.push(entry.id);
    map.set(entry.password, list);
  }

  const duplicates = new Set<string>();
  for (const ids of map.values()) {
    if (ids.length > 1) {
      for (const id of ids) duplicates.add(id);
    }
  }
  return duplicates;
}

export function normalizeDomain(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    const withProtocol = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
    const url = new URL(withProtocol);
    return url.hostname.replace(/^www\./, '');
  } catch {
    return trimmed.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
  }
}

export function createEntryId(): string {
  const cryptoApi = getCrypto();
  if (typeof cryptoApi.randomUUID === 'function') {
    return cryptoApi.randomUUID();
  }
  const bytes = cryptoApi.getRandomValues(new Uint8Array(12));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
