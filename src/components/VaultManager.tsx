import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import {
  analyzePasswordStrength,
  findDuplicatePasswordIds,
  generatePassword,
  isValidPin,
  normalizeDomain,
  sanitizePinInput,
} from '../lib/crypto';
import type {
  EncryptedVaultPayload,
  ExtensionSettings,
  VaultEntry,
} from '../lib/types';
import { StrengthMeter } from './StrengthMeter';

interface VaultManagerProps {
  unlocked: boolean;
  entries: VaultEntry[];
  payload: EncryptedVaultPayload | null;
  settings: ExtensionSettings;
  isDemoPin: boolean;
  onUnlock: (pin: string) => Promise<boolean>;
  onLock: () => void;
  onSaveCredential: (input: {
    siteName: string;
    domain: string;
    url: string;
    username: string;
    password: string;
    notes?: string;
    autoSaved: boolean;
  }) => Promise<boolean>;
  onRotatePassword: (entry: VaultEntry) => Promise<void>;
  onDeleteEntry: (id: string) => Promise<void>;
}

type FilterMode = 'all' | 'strong' | 'attention';

export function VaultManager({
  unlocked,
  entries,
  payload,
  settings,
  isDemoPin,
  onUnlock,
  onLock,
  onSaveCredential,
  onRotatePassword,
  onDeleteEntry,
}: VaultManagerProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<FilterMode>('all');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Unlock form state
  const [unlockPin, setUnlockPin] = useState('');
  const [unlockError, setUnlockError] = useState('');
  const [unlocking, setUnlocking] = useState(false);

  // Add entry modal state
  const [addOpen, setAddOpen] = useState(false);
  const [newSiteName, setNewSiteName] = useState('');
  const [newDomain, setNewDomain] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState(() =>
    generatePassword(settings.generator),
  );
  const [newNotes, setNewNotes] = useState('');
  const [addError, setAddError] = useState('');

  const duplicateIds = findDuplicatePasswordIds(entries);

  const stats = entries.reduce(
    (acc, item) => {
      const strength = analyzePasswordStrength(item.password);
      const isWeakOrReused =
        strength.tier === 'weak' ||
        strength.tier === 'fair' ||
        duplicateIds.has(item.id);
      if (isWeakOrReused) acc.attention += 1;
      else acc.strong += 1;
      return acc;
    },
    { strong: 0, attention: 0 },
  );

  const handleUnlock = async (e: FormEvent) => {
    e.preventDefault();
    setUnlockError('');
    const cleanPin = sanitizePinInput(unlockPin);
    if (!isValidPin(cleanPin)) {
      setUnlockError('Enter a 4-digit numeric PIN to decrypt the vault.');
      return;
    }
    setUnlocking(true);
    const ok = await onUnlock(cleanPin);
    setUnlocking(false);
    if (!ok) {
      setUnlockError('Incorrect 4-digit PIN. AES-GCM authentication failed.');
    } else {
      setUnlockPin('');
    }
  };

  const handleAddSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setAddError('');
    const domain = normalizeDomain(newDomain);
    if (!domain) {
      setAddError('Enter a valid website domain (for example: github.com).');
      return;
    }
    if (!newUsername.trim()) {
      setAddError('Enter a username or email address.');
      return;
    }
    if (!newPassword.trim()) {
      setAddError('Enter or generate a password.');
      return;
    }

    const ok = await onSaveCredential({
      siteName: newSiteName.trim() || domain,
      domain,
      url: `https://${domain}`,
      username: newUsername.trim(),
      password: newPassword,
      notes: newNotes.trim() || undefined,
      autoSaved: false,
    });

    if (ok) {
      setAddOpen(false);
      setNewSiteName('');
      setNewDomain('');
      setNewUsername('');
      setNewNotes('');
      setNewPassword(generatePassword(settings.generator));
    }
  };

  const handleExportEncrypted = () => {
    if (!payload) return;
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'keysmith-encrypted-vault.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const copyPassword = async (password: string, id: string) => {
    try {
      await navigator.clipboard.writeText(password);
    } catch {
      // ignore clipboard restriction in headless browser
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  if (!unlocked) {
    return (
      <div className="max-w-md mx-auto mt-10 bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-slate-900">
            <Lock className="h-5 w-5 text-blue-700" aria-hidden="true" />
            <h2 className="text-lg font-bold">Encrypted Vault Locked</h2>
          </div>
          <p className="text-sm text-slate-600">
            Enter your 4-digit PIN code to decrypt{' '}
            <span className="font-mono tabular-nums font-medium text-slate-800">
              {payload?.entryCount ?? 0}
            </span>{' '}
            saved credentials stored locally in AES-256-GCM ciphertext.
          </p>
        </div>

        <form onSubmit={handleUnlock} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label
              htmlFor="vault-pin-code"
              className="block text-xs font-medium text-slate-700"
            >
              4-Digit PIN
            </label>
            <input
              id="vault-pin-code"
              type="password"
              inputMode="numeric"
              maxLength={4}
              value={unlockPin}
              onChange={(e) => setUnlockPin(sanitizePinInput(e.target.value))}
              placeholder="••••"
              autoComplete="off"
              className="w-full px-3 py-2.5 text-center font-mono text-xl tracking-[0.5em] bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          {unlockError && (
            <p role="alert" className="text-xs font-medium text-red-700">
              {unlockError}
            </p>
          )}
          <button
            type="submit"
            disabled={unlocking}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors disabled:opacity-60"
          >
            <Unlock className="h-4 w-4" aria-hidden="true" />
            <span>{unlocking ? 'Decrypting Vault...' : 'Unlock Encrypted Vault'}</span>
          </button>
        </form>

        {isDemoPin && (
          <p className="text-xs text-slate-500 pt-3 border-t border-slate-100">
            Demo 4-digit PIN:{' '}
            <code className="font-mono font-semibold text-slate-700">4821</code>
          </p>
        )}
      </div>
    );
  }

  const query = search.trim().toLowerCase();
  const visibleEntries = entries.filter((item) => {
    const matchesQuery =
      !query ||
      item.domain.toLowerCase().includes(query) ||
      item.siteName.toLowerCase().includes(query) ||
      item.username.toLowerCase().includes(query);

    if (!matchesQuery) return false;
    const strength = analyzePasswordStrength(item.password);
    const needsAttention =
      strength.tier === 'weak' ||
      strength.tier === 'fair' ||
      duplicateIds.has(item.id);

    if (filter === 'strong') return !needsAttention;
    if (filter === 'attention') return needsAttention;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Flat 4-column metric bar (single elevation, hairline dividers) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Saved Credentials</p>
          <p className="mt-1 text-2xl font-bold text-slate-900 font-mono tabular-nums">
            {entries.length}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Strong Passwords</p>
          <p className="mt-1 text-2xl font-bold text-emerald-700 font-mono tabular-nums">
            {stats.strong}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Weak or Reused</p>
          <p
            className={`mt-1 text-2xl font-bold font-mono tabular-nums ${
              stats.attention > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {stats.attention}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Vault Cipher</p>
          <p className="mt-1 text-base font-semibold text-slate-900 font-mono">
            AES-256-GCM
          </p>
          <p className="text-xs text-slate-500 font-mono tabular-nums">
            PBKDF2-SHA256
          </p>
        </div>
      </div>

      {/* Controls Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 flex-1 min-w-[260px]">
          <div className="relative flex-1 max-w-sm min-w-[200px]">
            <Search
              className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Search encrypted vault"
              placeholder="Filter by site, domain, or email..."
              className="w-full pl-9 pr-3 py-2 text-sm bg-white border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div
            role="group"
            aria-label="Filter passwords by strength"
            className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg"
          >
            {(
              [
                ['all', `All (${entries.length})`],
                ['strong', `Strong (${stats.strong})`],
                ['attention', `Needs Attention (${stats.attention})`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  filter === key
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportEncrypted}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export Encrypted JSON</span>
          </button>
          <button
            type="button"
            onClick={onLock}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap"
          >
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Lock Vault</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setNewPassword(generatePassword(settings.generator));
              setAddError('');
              setAddOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Add Login</span>
          </button>
        </div>
      </div>

      {/* Vault Data Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        {visibleEntries.length === 0 ? (
          <div className="py-14 px-6 text-center space-y-3">
            <p className="text-sm font-semibold text-slate-900">
              {entries.length === 0
                ? 'Your encrypted vault is empty'
                : 'No credentials match this filter'}
            </p>
            <p className="text-xs text-slate-500 max-w-sm mx-auto">
              {entries.length === 0
                ? 'Create an account in the Live Sandbox or add a login manually to store it locally with AES-256-GCM.'
                : 'Clear your search or switch filter tabs to view all saved logins.'}
            </p>
            {entries.length === 0 && (
              <button
                type="button"
                onClick={() => setAddOpen(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Add First Login</span>
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">Site & Domain</th>
                  <th className="py-3 px-4">Account</th>
                  <th className="py-3 px-4">Password</th>
                  <th className="py-3 px-4">Strength</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {visibleEntries.map((entry) => {
                  const strength = analyzePasswordStrength(entry.password);
                  const isDuplicate = duplicateIds.has(entry.id);
                  const isRevealed = Boolean(revealedIds[entry.id]);

                  const StatusIcon =
                    strength.tier === 'weak' || isDuplicate
                      ? ShieldAlert
                      : strength.tier === 'fair'
                        ? AlertTriangle
                        : strength.tier === 'strong'
                          ? CheckCircle2
                          : ShieldCheck;

                  const statusClass =
                    strength.tier === 'weak' || isDuplicate
                      ? 'text-red-700'
                      : strength.tier === 'fair'
                        ? 'text-amber-700'
                        : 'text-emerald-700';

                  return (
                    <tr
                      key={entry.id}
                      className="hover:bg-slate-50/70 transition-colors"
                    >
                      <td className="py-3 px-4 align-middle">
                        <div className="font-medium text-slate-900">
                          {entry.siteName}
                        </div>
                        <div className="text-xs text-slate-500 font-mono">
                          {entry.domain}
                          {entry.autoSaved ? ' · Auto-saved' : ''}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-middle text-xs text-slate-700">
                        {entry.username}
                      </td>

                      <td className="py-3 px-4 align-middle">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-xs text-slate-800 max-w-[200px] truncate">
                            {isRevealed
                              ? entry.password
                              : '•'.repeat(Math.min(entry.password.length, 16))}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              setRevealedIds((prev) => ({
                                ...prev,
                                [entry.id]: !prev[entry.id],
                              }))
                            }
                            aria-label={
                              isRevealed
                                ? `Hide password for ${entry.domain}`
                                : `Reveal password for ${entry.domain}`
                            }
                            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded"
                          >
                            {isRevealed ? (
                              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                            ) : (
                              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => copyPassword(entry.password, entry.id)}
                            aria-label={`Copy password for ${entry.domain}`}
                            className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded"
                          >
                            {copiedId === entry.id ? (
                              <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                            )}
                          </button>
                        </div>
                      </td>

                      <td className="py-3 px-4 align-middle">
                        <div className={`inline-flex items-center gap-1.5 text-xs font-medium ${statusClass}`}>
                          <StatusIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>
                            {isDuplicate ? 'Reused' : strength.label}
                          </span>
                          <span className="text-slate-400" aria-hidden="true">
                            ·
                          </span>
                          <span className="font-mono tabular-nums text-slate-500 font-normal">
                            {strength.entropyBits} bits
                          </span>
                        </div>
                      </td>

                      <td className="py-3 px-4 align-middle text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onRotatePassword(entry)}
                            aria-label={`Rotate password for ${entry.domain}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-md whitespace-nowrap"
                          >
                            <RefreshCw className="h-3 w-3" aria-hidden="true" />
                            <span>Rotate</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteEntry(entry.id)}
                            aria-label={`Delete ${entry.domain}`}
                            className="p-1.5 text-slate-400 hover:text-red-700 hover:bg-red-50 rounded-md"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add Login Modal */}
      {addOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Add New Encrypted Login"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40"
        >
          <div className="w-full max-w-md bg-white border border-slate-200 rounded-xl shadow-xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-base font-bold text-slate-900">
                Add Encrypted Login
              </h3>
              <button
                type="button"
                onClick={() => setAddOpen(false)}
                aria-label="Close add login dialog"
                className="p-1 text-slate-400 hover:text-slate-700 rounded"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleAddSubmit} className="space-y-3.5" noValidate>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label
                    htmlFor="add-site-name"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Site Name
                  </label>
                  <input
                    id="add-site-name"
                    type="text"
                    value={newSiteName}
                    onChange={(e) => setNewSiteName(e.target.value)}
                    placeholder="Vercel"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="add-domain"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Domain
                  </label>
                  <input
                    id="add-domain"
                    type="text"
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    placeholder="vercel.com"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="add-username"
                  className="block text-xs font-medium text-slate-700"
                >
                  Username or Email
                </label>
                <input
                  id="add-username"
                  type="text"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="maya@northstar.io"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="add-password"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Password
                  </label>
                  <button
                    type="button"
                    onClick={() =>
                      setNewPassword(generatePassword(settings.generator))
                    }
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800"
                  >
                    <RefreshCw className="h-3 w-3" aria-hidden="true" />
                    <span>Regenerate</span>
                  </button>
                </div>
                <input
                  id="add-password"
                  type="text"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                <StrengthMeter password={newPassword} compact />
              </div>

              {addError && (
                <p role="alert" className="text-xs font-medium text-red-700">
                  {addError}
                </p>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setAddOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg"
                >
                  Encrypt & Save
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
