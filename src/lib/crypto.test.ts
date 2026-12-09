import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzePasswordStrength,
  decryptVault,
  encryptVault,
  findDuplicatePasswordIds,
  generatePassword,
  isValidPin,
  normalizeDomain,
  sanitizePinInput,
} from './crypto';
import type { VaultEntry } from './types';

test('isValidPin and sanitizePinInput enforce strict 4-digit numeric PINs', () => {
  assert.equal(isValidPin('4821'), true);
  assert.equal(isValidPin('0000'), true);
  assert.equal(isValidPin('123'), false);
  assert.equal(isValidPin('12345'), false);
  assert.equal(isValidPin('12a4'), false);
  assert.equal(sanitizePinInput('a4b8-2199'), '4821');
});

test('generatePassword enforces requested length and enabled character pools', () => {
  const pwd = generatePassword({
    length: 24,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
    excludeAmbiguous: true,
  });

  assert.equal(pwd.length, 24);
  assert.match(pwd, /[A-Z]/);
  assert.match(pwd, /[a-z]/);
  assert.match(pwd, /[0-9]/);
  assert.match(pwd, /[^A-Za-z0-9]/);
  // Ambiguous characters excluded
  assert.doesNotMatch(pwd, /[Il1O0]/);
});

test('generatePassword clamps out-of-range lengths safely', () => {
  const shortPwd = generatePassword({
    length: 2,
    uppercase: false,
    lowercase: true,
    numbers: false,
    symbols: false,
    excludeAmbiguous: false,
  });
  assert.equal(shortPwd.length, 8);
  assert.match(shortPwd, /^[a-z]+$/);
});

test('analyzePasswordStrength differentiates weak, fair, strong, and very strong passwords', () => {
  const weak = analyzePasswordStrength('abc123');
  assert.equal(weak.tier, 'weak');
  assert.ok(weak.entropyBits < 45);

  const veryStrong = analyzePasswordStrength('k9R#mP4vQ7!xL2wN8@zB');
  assert.equal(veryStrong.tier, 'very-strong');
  assert.ok(veryStrong.entropyBits >= 96);
});

test('encryptVault and decryptVault round-trip entries with a 4-digit PIN and reject wrong or invalid PINs', async () => {
  const sampleEntries: VaultEntry[] = [
    {
      id: 'entry-1',
      siteName: 'Stripe',
      domain: 'stripe.com',
      url: 'https://stripe.com/register',
      username: 'alex@acme.dev',
      password: 'Z8!vK2@mP9#qL5&tN4',
      createdAt: '2026-12-09T10:00:00.000Z',
      updatedAt: '2026-12-09T10:00:00.000Z',
      autoSaved: true,
    },
  ];

  await assert.rejects(
    async () => encryptVault(sampleEntries, 'master-secret', 10_000),
    /PIN must be exactly 4 digits/,
  );

  const payload1 = await encryptVault(sampleEntries, '4821', 10_000);
  const payload2 = await encryptVault(sampleEntries, '4821', 10_000);

  assert.equal(payload1.algorithm, 'AES-256-GCM');
  assert.equal(payload1.kdf, 'PBKDF2-SHA256');
  assert.equal(payload1.entryCount, 1);
  // Random salt & IV guarantee distinct ciphertexts
  assert.notEqual(payload1.salt, payload2.salt);
  assert.notEqual(payload1.iv, payload2.iv);
  assert.notEqual(payload1.ciphertext, payload2.ciphertext);

  const decrypted = await decryptVault(payload1, '4821');
  assert.deepEqual(decrypted, sampleEntries);

  await assert.rejects(
    async () => decryptVault(payload1, '9999'),
    /Incorrect 4-digit PIN/,
  );
  await assert.rejects(
    async () => decryptVault(payload1, '12'),
    /Enter a valid 4-digit PIN/,
  );
});

test('findDuplicatePasswordIds flags reused passwords accurately', () => {
  const entries: VaultEntry[] = [
    {
      id: 'a',
      siteName: 'Alpha',
      domain: 'alpha.io',
      url: 'https://alpha.io',
      username: 'u1',
      password: 'shared-password-123',
      createdAt: '',
      updatedAt: '',
    },
    {
      id: 'b',
      siteName: 'Beta',
      domain: 'beta.io',
      url: 'https://beta.io',
      username: 'u2',
      password: 'unique-password-456',
      createdAt: '',
      updatedAt: '',
    },
    {
      id: 'c',
      siteName: 'Gamma',
      domain: 'gamma.io',
      url: 'https://gamma.io',
      username: 'u3',
      password: 'shared-password-123',
      createdAt: '',
      updatedAt: '',
    },
  ];

  const dupes = findDuplicatePasswordIds(entries);
  assert.equal(dupes.has('a'), true);
  assert.equal(dupes.has('c'), true);
  assert.equal(dupes.has('b'), false);
});

test('normalizeDomain extracts clean hostname from URLs and bare domains', () => {
  assert.equal(normalizeDomain('https://www.GitHub.com/signup?ref=nav'), 'github.com');
  assert.equal(normalizeDomain('app.stripe.com/register'), 'app.stripe.com');
  assert.equal(normalizeDomain('  '), '');
});
