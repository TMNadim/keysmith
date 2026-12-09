export interface VaultEntry {
  id: string;
  siteName: string;
  domain: string;
  url: string;
  username: string;
  password: string;
  notes?: string;
  createdAt: string;
  updatedAt: string;
  autoSaved?: boolean;
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export type StrengthTier = 'weak' | 'fair' | 'strong' | 'very-strong';

export interface PasswordStrengthResult {
  entropyBits: number;
  tier: StrengthTier;
  label: string;
  crackTime: string;
  poolSize: number;
}

export interface EncryptedVaultPayload {
  version: 1;
  algorithm: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
  updatedAt: string;
  entryCount: number;
}

export interface ExtensionSettings {
  generator: PasswordOptions;
  autoSaveMode: 'prompt' | 'automatic';
  autoLockMinutes: number;
  autofillOnFocus: boolean;
}

export interface ExtensionFile {
  path: string;
  language: 'json' | 'javascript' | 'html' | 'css' | 'text';
  description: string;
  content: string;
}

export interface SandboxSite {
  id: string;
  name: string;
  domain: string;
  signupUrl: string;
  loginUrl: string;
  accentHex: string;
  headline: string;
  subheadline: string;
  usernameLabel: string;
  usernamePlaceholder: string;
  hasConfirmPassword: boolean;
  hasFullName: boolean;
}

export type WorkspaceView = 'sandbox' | 'vault' | 'extension' | 'security';
