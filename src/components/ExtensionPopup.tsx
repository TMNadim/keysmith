import { useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  Trash2,
  Unlock,
} from 'lucide-react';
import { generatePassword, isValidPin, sanitizePinInput } from '../lib/crypto';
import type { ExtensionSettings, VaultEntry } from '../lib/types';
import { StrengthMeter } from './StrengthMeter';

interface ExtensionPopupProps {
  unlocked: boolean;
  entries: VaultEntry[];
  activeDomain: string;
  settings: ExtensionSettings;
  isDemoPin: boolean;
  onUnlock: (pin: string) => Promise<boolean>;
  onLock: () => void;
  onDeleteEntry: (id: string) => Promise<void>;
  onAutofillEntry: (entry: VaultEntry) => void;
  onUpdateSettings: (next: ExtensionSettings) => void;
}

type PopupTab = 'vault' | 'generator' | 'options';

export function ExtensionPopup({
  unlocked,
  entries,
  activeDomain,
  settings,
  isDemoPin,
  onUnlock,
  onLock,
  onDeleteEntry,
  onAutofillEntry,
  onUpdateSettings,
}: ExtensionPopupProps) {
  const [tab, setTab] = useState<PopupTab>('vault');
  const [pinInput, setPinInput] = useState('');
  const [unlockError, setUnlockError] = useState('');
  const [unlocking, setUnlocking] = useState(false);

  const [search, setSearch] = useState('');
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [genLength, setGenLength] = useState(settings.generator.length);
  const [genSymbols, setGenSymbols] = useState(settings.generator.symbols);
  const [genNumbers, setGenNumbers] = useState(settings.generator.numbers);
  const [genUpper, setGenUpper] = useState(settings.generator.uppercase);
  const [generatedPwd, setGeneratedPwd] = useState(() =>
    generatePassword(settings.generator),
  );
  const [copiedGen, setCopiedGen] = useState(false);

  const handleUnlockSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setUnlockError('');
    const cleanPin = sanitizePinInput(pinInput);
    if (!isValidPin(cleanPin)) {
      setUnlockError('Enter a 4-digit numeric PIN.');
      return;
    }
    setUnlocking(true);
    const ok = await onUnlock(cleanPin);
    setUnlocking(false);
    if (!ok) {
      setUnlockError('Incorrect 4-digit PIN. Decryption failed.');
    } else {
      setPinInput('');
    }
  };

  const regenerate = (
    length = genLength,
    symbols = genSymbols,
    numbers = genNumbers,
    uppercase = genUpper,
  ) => {
    setGeneratedPwd(
      generatePassword({
        ...settings.generator,
        length,
        symbols,
        numbers,
        uppercase,
      }),
    );
  };

  const copyText = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API may be restricted in headless contexts; still provide UI feedback
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const copyGenerated = async () => {
    try {
      await navigator.clipboard.writeText(generatedPwd);
    } catch {
      // ignore clipboard restriction in headless browser
    }
    setCopiedGen(true);
    setTimeout(() => setCopiedGen(false), 1500);
  };

  const query = search.trim().toLowerCase();
  const filteredEntries = entries.filter(
    (item) =>
      item.domain.toLowerCase().includes(query) ||
      item.username.toLowerCase().includes(query) ||
      item.siteName.toLowerCase().includes(query),
  );

  const domainMatches = filteredEntries.filter(
    (item) =>
      item.domain === activeDomain || activeDomain.endsWith(`.${item.domain}`),
  );
  const otherEntries = filteredEntries.filter(
    (item) =>
      !(item.domain === activeDomain || activeDomain.endsWith(`.${item.domain}`)),
  );

  return (
    <aside
      aria-label="Chrome Extension Popup Preview"
      className="flex flex-col bg-white border border-slate-200 rounded-xl overflow-hidden w-full"
    >
      {/* Extension Popup Header */}
      <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 bg-slate-50/70">
        <div className="flex items-center gap-2 min-w-0">
          <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-white shrink-0">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <p className="text-sm font-semibold text-slate-900 leading-tight truncate">
              Keysmith Popup
            </p>
            <p className="text-xs text-slate-500 leading-tight tabular-nums">
              {unlocked ? `${entries.length} encrypted logins` : 'Vault locked'}
            </p>
          </div>
        </div>
        {unlocked && (
          <button
            type="button"
            onClick={onLock}
            aria-label="Lock extension vault"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Lock</span>
          </button>
        )}
      </div>

      {!unlocked ? (
        <div className="p-5 space-y-4">
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-slate-900">Enter 4-Digit PIN</h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Decrypt locally stored credentials with your 4-digit PIN code.
            </p>
          </div>
          <form onSubmit={handleUnlockSubmit} className="space-y-3" noValidate>
            <div className="space-y-1.5">
              <label
                htmlFor="popup-pin-code"
                className="block text-xs font-medium text-slate-700"
              >
                4-Digit PIN
              </label>
              <input
                id="popup-pin-code"
                type="password"
                inputMode="numeric"
                maxLength={4}
                value={pinInput}
                onChange={(e) => setPinInput(sanitizePinInput(e.target.value))}
                placeholder="••••"
                autoComplete="off"
                className="w-full px-3 py-2.5 text-center font-mono text-lg tracking-[0.5em] bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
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
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors disabled:opacity-60"
            >
              <Unlock className="h-4 w-4" aria-hidden="true" />
              <span>{unlocking ? 'Decrypting...' : 'Unlock with PIN'}</span>
            </button>
          </form>
          {isDemoPin && (
            <p className="text-xs text-slate-500 pt-2 border-t border-slate-100">
              Sandbox demo PIN:{' '}
              <code className="font-mono font-semibold text-slate-700">4821</code>
            </p>
          )}
        </div>
      ) : (
        <>
          {/* Popup Tabs */}
          <div
            role="tablist"
            aria-label="Extension popup sections"
            className="grid grid-cols-3 border-b border-slate-200 bg-white"
          >
            {(
              [
                ['vault', 'Vault'],
                ['generator', 'Generator'],
                ['options', 'Options'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={tab === key}
                onClick={() => setTab(key)}
                className={`py-2.5 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                  tab === key
                    ? 'border-blue-700 text-blue-700'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {tab === 'vault' && (
            <div className="p-4 flex flex-col gap-3">
              <div className="relative">
                <Search
                  className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  aria-label="Search extension popup vault"
                  placeholder="Search saved logins..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="space-y-3 max-h-[390px] overflow-y-auto pr-0.5">
                {domainMatches.length > 0 && (
                  <div className="space-y-1.5">
                    <p className="text-xs font-medium text-slate-500">
                      Matching {activeDomain}
                    </p>
                    <ul className="divide-y divide-slate-100 border border-slate-200 rounded-lg bg-slate-50/50">
                      {domainMatches.map((entry) => (
                        <li key={entry.id} className="p-2.5 flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-slate-900 truncate">
                              {entry.siteName}
                            </p>
                            <p className="text-xs text-slate-600 truncate">
                              {entry.username}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => onAutofillEntry(entry)}
                            aria-label={`Autofill ${entry.domain} login`}
                            className="px-2.5 py-1 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                          >
                            Autofill
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs text-slate-500">
                    <span className="font-medium">All Saved Logins</span>
                    <span className="tabular-nums">{filteredEntries.length}</span>
                  </div>

                  {filteredEntries.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg px-4">
                      No matching logins. Create an account in the browser sandbox to auto-save one.
                    </div>
                  ) : (
                    <ul className="divide-y divide-slate-100 border border-slate-200 rounded-lg bg-white">
                      {[...domainMatches, ...otherEntries].map((entry) => {
                        const isRevealed = Boolean(revealedIds[entry.id]);
                        return (
                          <li key={entry.id} className="p-2.5 space-y-1.5">
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <p className="text-xs font-semibold text-slate-900 truncate">
                                  {entry.siteName}{' '}
                                  <span className="font-normal text-slate-400">
                                    · {entry.domain}
                                  </span>
                                </p>
                                <p className="text-xs text-slate-600 truncate">
                                  {entry.username}
                                </p>
                              </div>
                              <div className="flex items-center gap-1 shrink-0">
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
                                  className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors"
                                >
                                  {isRevealed ? (
                                    <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : (
                                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => copyText(entry.password, entry.id)}
                                  aria-label={`Copy password for ${entry.domain}`}
                                  className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors"
                                >
                                  {copiedId === entry.id ? (
                                    <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
                                  ) : (
                                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => onDeleteEntry(entry.id)}
                                  aria-label={`Delete ${entry.domain} from popup`}
                                  className="p-1.5 text-slate-400 hover:text-red-700 hover:bg-red-50 rounded transition-colors"
                                >
                                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              </div>
                            </div>
                            {isRevealed && (
                              <p className="font-mono text-xs text-slate-800 bg-slate-50 px-2 py-1 rounded border border-slate-200 break-all">
                                {entry.password}
                              </p>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          )}

          {tab === 'generator' && (
            <div className="p-4 space-y-4">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg font-mono text-sm text-slate-900 break-all select-all">
                {generatedPwd}
              </div>

              <StrengthMeter password={generatedPwd} compact />

              <div className="space-y-3 pt-1">
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <label htmlFor="popup-gen-length" className="font-medium text-slate-700">
                      Password Length
                    </label>
                    <span className="font-mono tabular-nums text-slate-900 font-semibold">
                      {genLength}
                    </span>
                  </div>
                  <input
                    id="popup-gen-length"
                    type="range"
                    min={12}
                    max={40}
                    value={genLength}
                    onChange={(e) => {
                      const next = Number(e.target.value);
                      setGenLength(next);
                      regenerate(next, genSymbols, genNumbers, genUpper);
                    }}
                    className="w-full accent-blue-700"
                  />
                </div>

                <div className="grid grid-cols-3 gap-2 text-xs">
                  <label className="flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={genUpper}
                      onChange={(e) => {
                        setGenUpper(e.target.checked);
                        regenerate(genLength, genSymbols, genNumbers, e.target.checked);
                      }}
                      className="rounded accent-blue-700"
                    />
                    <span>A–Z</span>
                  </label>
                  <label className="flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={genNumbers}
                      onChange={(e) => {
                        setGenNumbers(e.target.checked);
                        regenerate(genLength, genSymbols, e.target.checked, genUpper);
                      }}
                      className="rounded accent-blue-700"
                    />
                    <span>0–9</span>
                  </label>
                  <label className="flex items-center gap-1.5 text-slate-700">
                    <input
                      type="checkbox"
                      checked={genSymbols}
                      onChange={(e) => {
                        setGenSymbols(e.target.checked);
                        regenerate(genLength, e.target.checked, genNumbers, genUpper);
                      }}
                      className="rounded accent-blue-700"
                    />
                    <span>!@#$</span>
                  </label>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => regenerate()}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Regenerate</span>
                </button>
                <button
                  type="button"
                  onClick={copyGenerated}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors"
                >
                  {copiedGen ? (
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{copiedGen ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          )}

          {tab === 'options' && (
            <div className="p-4 space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="popup-autosave-mode"
                  className="block text-xs font-medium text-slate-700"
                >
                  Signup Auto-Save Behavior
                </label>
                <select
                  id="popup-autosave-mode"
                  value={settings.autoSaveMode}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      autoSaveMode:
                        e.target.value === 'automatic' ? 'automatic' : 'prompt',
                    })
                  }
                  className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  <option value="prompt">Ask before saving (Recommended)</option>
                  <option value="automatic">Save automatically on submit</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="popup-autolock-minutes"
                  className="block text-xs font-medium text-slate-700"
                >
                  Auto-Lock Vault Timeout
                </label>
                <select
                  id="popup-autolock-minutes"
                  value={settings.autoLockMinutes}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      autoLockMinutes: Number(e.target.value),
                    })
                  }
                  className="w-full px-3 py-2 text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                >
                  <option value={5}>5 minutes</option>
                  <option value={15}>15 minutes</option>
                  <option value={60}>1 hour</option>
                </select>
              </div>

              <label className="flex items-start gap-2.5 text-xs text-slate-700 pt-1">
                <input
                  type="checkbox"
                  checked={settings.autofillOnFocus}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      autofillOnFocus: e.target.checked,
                    })
                  }
                  className="mt-0.5 rounded accent-blue-700"
                />
                <span>
                  Open password suggestion automatically when focusing empty signup password fields
                </span>
              </label>
            </div>
          )}
        </>
      )}
    </aside>
  );
}
