import {
  DEFAULT_PASSWORD_OPTIONS,
  decryptVault,
  encryptVault,
} from './crypto';
import type {
  EncryptedVaultPayload,
  ExtensionSettings,
  VaultEntry,
} from './types';

export const VAULT_STORAGE_KEY = 'keysmith_encrypted_vault_v1';
export const SETTINGS_STORAGE_KEY = 'keysmith_extension_settings_v1';
export const DEMO_MASTER_PASSWORD = 'keysmith-demo';

// Faster PBKDF2 iterations in web simulator UI for instant unlock responsiveness;
// real exported Chrome extension uses full 310,000 PBKDF2 iterations.
export const SIMULATOR_KDF_ITERATIONS = 100_000;

export const DEFAULT_SETTINGS: ExtensionSettings = {
  generator: { ...DEFAULT_PASSWORD_OPTIONS },
  autoSaveMode: 'prompt',
  autoLockMinutes: 15,
  autofillOnFocus: true,
};

export const SEED_VAULT_ENTRIES: VaultEntry[] = [
  {
    id: 'seed-github-01',
    siteName: 'GitHub',
    domain: 'github.com',
    url: 'https://github.com/login',
    username: 'maya.lin@northstar.io',
    password: 'k9R#mP4vQ7!xL2wN8@zB',
    notes: 'Primary engineering organization account',
    createdAt: '2026-11-18T09:24:00.000Z',
    updatedAt: '2026-11-18T09:24:00.000Z',
    autoSaved: true,
  },
  {
    id: 'seed-linear-02',
    siteName: 'Linear',
    domain: 'linear.app',
    url: 'https://linear.app/login',
    username: 'maya.lin@northstar.io',
    password: 'T6$cH9pW3&nF5yD8*jV2',
    notes: 'Product roadmap & issue tracking',
    createdAt: '2026-11-29T14:10:00.000Z',
    updatedAt: '2026-11-29T14:10:00.000Z',
    autoSaved: true,
  },
  {
    id: 'seed-figma-03',
    siteName: 'Figma',
    domain: 'figma.com',
    url: 'https://figma.com/login',
    username: 'maya@lin-studio.design',
    password: 'studio26',
    notes: 'Design system workspace — rotate to stronger password',
    createdAt: '2026-10-04T16:45:00.000Z',
    updatedAt: '2026-10-04T16:45:00.000Z',
    autoSaved: false,
  },
];

export function loadEncryptedPayload(): EncryptedVaultPayload | null {
  try {
    const raw = localStorage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as EncryptedVaultPayload;
    if (
      parsed &&
      parsed.version === 1 &&
      typeof parsed.ciphertext === 'string' &&
      typeof parsed.salt === 'string' &&
      typeof parsed.iv === 'string'
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

export function saveEncryptedPayload(payload: EncryptedVaultPayload): void {
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(payload));
}

export function loadSettings(): ExtensionSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<ExtensionSettings>;
    return {
      generator: {
        ...DEFAULT_PASSWORD_OPTIONS,
        ...(parsed.generator ?? {}),
      },
      autoSaveMode: parsed.autoSaveMode === 'automatic' ? 'automatic' : 'prompt',
      autoLockMinutes:
        typeof parsed.autoLockMinutes === 'number' && parsed.autoLockMinutes >= 1
          ? parsed.autoLockMinutes
          : DEFAULT_SETTINGS.autoLockMinutes,
      autofillOnFocus:
        typeof parsed.autofillOnFocus === 'boolean'
          ? parsed.autofillOnFocus
          : DEFAULT_SETTINGS.autofillOnFocus,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: ExtensionSettings): void {
  localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
}

export async function initializeOrLoadVault(): Promise<{
  entries: VaultEntry[];
  payload: EncryptedVaultPayload;
  unlockedWithDemo: boolean;
}> {
  const existing = loadEncryptedPayload();
  if (existing) {
    try {
      const entries = await decryptVault(existing, DEMO_MASTER_PASSWORD);
      return { entries, payload: existing, unlockedWithDemo: true };
    } catch {
      // User changed master password — require explicit unlock
      return { entries: [], payload: existing, unlockedWithDemo: false };
    }
  }

  const payload = await encryptVault(
    SEED_VAULT_ENTRIES,
    DEMO_MASTER_PASSWORD,
    SIMULATOR_KDF_ITERATIONS,
  );
  saveEncryptedPayload(payload);
  return {
    entries: [...SEED_VAULT_ENTRIES],
    payload,
    unlockedWithDemo: true,
  };
}
