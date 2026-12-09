import { useEffect, useState } from 'react';
import {
  Download,
  FileCode2,
  Globe,
  KeyRound,
  Lock,
  Menu,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { BrowserSandbox } from './components/BrowserSandbox';
import { ExtensionFilesView } from './components/ExtensionFilesView';
import { ExtensionPopup } from './components/ExtensionPopup';
import { SecuritySettingsView } from './components/SecuritySettingsView';
import { VaultManager } from './components/VaultManager';
import {
  createEntryId,
  decryptVault,
  encryptVault,
  generatePassword,
  normalizeDomain,
} from './lib/crypto';
import { SANDBOX_SITES } from './lib/sandboxSites';
import {
  DEMO_MASTER_PASSWORD,
  SIMULATOR_KDF_ITERATIONS,
  initializeOrLoadVault,
  loadSettings,
  saveEncryptedPayload,
  saveSettings,
} from './lib/storage';
import type {
  EncryptedVaultPayload,
  ExtensionSettings,
  VaultEntry,
  WorkspaceView,
} from './lib/types';
import { downloadExtensionZip } from './lib/zipBuilder';

const NAV_ITEMS: Array<{
  id: WorkspaceView;
  label: string;
  description: string;
  icon: typeof Globe;
}> = [
  {
    id: 'sandbox',
    label: 'Live Sandbox',
    description: 'Test signup generation & auto-save',
    icon: Globe,
  },
  {
    id: 'vault',
    label: 'Encrypted Vault',
    description: 'Manage AES-256-GCM credentials',
    icon: ShieldCheck,
  },
  {
    id: 'extension',
    label: 'Extension Files',
    description: 'Inspect Manifest V3 & install',
    icon: FileCode2,
  },
  {
    id: 'security',
    label: 'Security & Crypto',
    description: 'Defaults, key rotation & ciphertext',
    icon: SlidersHorizontal,
  },
];

export default function App() {
  const [view, setView] = useState<WorkspaceView>('sandbox');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [ready, setReady] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [sessionSecret, setSessionSecret] = useState<string | null>(null);
  const [isDemoPassword, setIsDemoPassword] = useState(true);
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [payload, setPayload] = useState<EncryptedVaultPayload | null>(null);
  const [settings, setSettings] = useState<ExtensionSettings>(() => loadSettings());

  const [activeSiteId, setActiveSiteId] = useState(SANDBOX_SITES[0].id);
  const [autofillSignal, setAutofillSignal] = useState<{
    entry: VaultEntry;
    nonce: number;
  } | null>(null);

  const [downloading, setDownloading] = useState(false);
  const [lastDownloadedFile, setLastDownloadedFile] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    initializeOrLoadVault().then((res) => {
      if (!active) return;
      setPayload(res.payload);
      if (res.unlockedWithDemo) {
        setEntries(res.entries);
        setUnlocked(true);
        setSessionSecret(DEMO_MASTER_PASSWORD);
        setIsDemoPassword(true);
      } else {
        setEntries([]);
        setUnlocked(false);
        setSessionSecret(null);
        setIsDemoPassword(false);
      }
      setReady(true);
    });
    return () => {
      active = false;
    };
  }, []);

  const persistEntries = async (nextEntries: VaultEntry[], secret: string) => {
    const encrypted = await encryptVault(
      nextEntries,
      secret,
      SIMULATOR_KDF_ITERATIONS,
    );
    saveEncryptedPayload(encrypted);
    setPayload(encrypted);
    setEntries(nextEntries);
  };

  const handleUnlock = async (masterPassword: string): Promise<boolean> => {
    if (!payload) return false;
    try {
      const decrypted = await decryptVault(payload, masterPassword);
      setEntries(decrypted);
      setSessionSecret(masterPassword);
      setUnlocked(true);
      setIsDemoPassword(masterPassword === DEMO_MASTER_PASSWORD);
      return true;
    } catch {
      return false;
    }
  };

  const handleLock = () => {
    setUnlocked(false);
    setSessionSecret(null);
    setEntries([]);
  };

  const handleSaveCredential = async (input: {
    siteName: string;
    domain: string;
    url: string;
    username: string;
    password: string;
    notes?: string;
    autoSaved: boolean;
  }): Promise<boolean> => {
    if (!unlocked || !sessionSecret) return false;
    const cleanDomain = normalizeDomain(input.domain);
    const now = new Date().toISOString();

    const existingIdx = entries.findIndex(
      (item) =>
        item.domain === cleanDomain &&
        item.username.toLowerCase() === input.username.trim().toLowerCase(),
    );

    const nextEntries = [...entries];
    if (existingIdx >= 0) {
      nextEntries[existingIdx] = {
        ...nextEntries[existingIdx],
        siteName: input.siteName || nextEntries[existingIdx].siteName,
        url: input.url || nextEntries[existingIdx].url,
        password: input.password,
        notes: input.notes ?? nextEntries[existingIdx].notes,
        updatedAt: now,
        autoSaved: input.autoSaved,
      };
    } else {
      nextEntries.unshift({
        id: createEntryId(),
        siteName: input.siteName || cleanDomain,
        domain: cleanDomain,
        url: input.url || `https://${cleanDomain}`,
        username: input.username.trim(),
        password: input.password,
        notes: input.notes,
        createdAt: now,
        updatedAt: now,
        autoSaved: input.autoSaved,
      });
    }

    await persistEntries(nextEntries, sessionSecret);
    return true;
  };

  const handleRotatePassword = async (entry: VaultEntry) => {
    if (!unlocked || !sessionSecret) return;
    const rotated = generatePassword(settings.generator);
    const now = new Date().toISOString();
    const nextEntries = entries.map((item) =>
      item.id === entry.id
        ? { ...item, password: rotated, updatedAt: now }
        : item,
    );
    await persistEntries(nextEntries, sessionSecret);
  };

  const handleDeleteEntry = async (id: string) => {
    if (!unlocked || !sessionSecret) return;
    const nextEntries = entries.filter((item) => item.id !== id);
    await persistEntries(nextEntries, sessionSecret);
  };

  const handleUpdateSettings = (next: ExtensionSettings) => {
    setSettings(next);
    saveSettings(next);
  };

  const handleChangeMasterPassword = async (
    currentPassword: string,
    nextPassword: string,
  ): Promise<{ ok: boolean; error?: string }> => {
    if (!payload) return { ok: false, error: 'Vault not initialized.' };
    try {
      const verifiedEntries = await decryptVault(payload, currentPassword);
      await persistEntries(verifiedEntries, nextPassword);
      setSessionSecret(nextPassword);
      setIsDemoPassword(nextPassword === DEMO_MASTER_PASSWORD);
      return { ok: true };
    } catch {
      return { ok: false, error: 'Current master password is incorrect.' };
    }
  };

  const handleDownloadZip = async () => {
    setDownloading(true);
    try {
      const filename = await downloadExtensionZip(settings);
      setLastDownloadedFile(filename);
    } finally {
      setDownloading(false);
    }
  };

  const activeNav = NAV_ITEMS.find((n) => n.id === view) ?? NAV_ITEMS[0];
  const activeSite =
    SANDBOX_SITES.find((s) => s.id === activeSiteId) ?? SANDBOX_SITES[0];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Desktop Sidebar (248px) */}
      <aside className="hidden lg:flex lg:flex-col lg:w-[248px] lg:shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-200">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white shrink-0">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
          </span>
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap font-display">
            Keysmith
          </span>
        </div>

        <nav aria-label="Primary workspace navigation" className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = item.id === view;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors text-left whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
                {item.id === 'vault' && unlocked && (
                  <span className="ml-auto font-mono text-xs tabular-nums text-slate-500">
                    {entries.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Manifest V3 Extension</p>
          <p>AES-256-GCM · Local Storage</p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[80vw] bg-white h-full border-r border-slate-200 flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200">
              <div className="flex items-center gap-2">
                <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-slate-900 text-white">
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                </span>
                <span className="text-base font-bold text-slate-900 font-display">
                  Keysmith
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-1.5 text-slate-500 hover:text-slate-900 rounded"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <nav aria-label="Mobile workspace navigation" className="p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = item.id === view;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setView(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg text-left ${
                      active
                        ? 'bg-blue-50 text-blue-800'
                        : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb Left — Primary Action Right */}
        <header className="h-14 lg:h-16 px-4 sm:px-6 bg-white border-b border-slate-200 flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-1 text-slate-600 hover:text-slate-900 hover:bg-slate-100 rounded-lg"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
              <span className="font-semibold text-slate-900 whitespace-nowrap lg:hidden">
                Keysmith
              </span>
              <span className="hidden lg:inline text-slate-500 whitespace-nowrap">
                Keysmith
              </span>
              <span className="text-slate-300" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 truncate">
                {activeNav.label}
              </span>
            </nav>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {unlocked && (
              <button
                type="button"
                onClick={handleLock}
                className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Lock Vault</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleDownloadZip}
              disabled={downloading}
              className="inline-flex items-center gap-1.5 px-3 sm:px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="sm:hidden">{downloading ? 'Zip...' : 'Download'}</span>
              <span className="hidden sm:inline">
                {downloading ? 'Building...' : 'Download Extension'}
              </span>
            </button>
          </div>
        </header>

        {/* Main Content Viewport */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1360px] w-full mx-auto space-y-6">
          {/* Contextual Page Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="space-y-1">
              <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900">
                {view === 'sandbox' && 'Chrome Extension Live Sandbox'}
                {view === 'vault' && 'Encrypted Credential Vault'}
                {view === 'extension' && 'Manifest V3 Source & Installation'}
                {view === 'security' && 'Security & Cryptographic Settings'}
              </h1>
              <p className="text-sm text-slate-600">
                {view === 'sandbox' &&
                  'Test generating strong passwords on online signup forms and auto-saving them into the local AES-256-GCM vault.'}
                {view === 'vault' &&
                  'Inspect, reveal, rotate, and export locally encrypted passwords stored by the Keysmith Chrome extension.'}
                {view === 'extension' &&
                  'Review every script inside the Chrome extension package and load it unpacked via chrome://extensions.'}
                {view === 'security' &&
                  'Customize generator policies, rotate your Master Password, and audit the live encrypted ciphertext blob.'}
              </p>
            </div>
            {lastDownloadedFile && view !== 'extension' && (
              <p className="text-xs font-medium text-emerald-700">
                Saved <code className="font-mono">{lastDownloadedFile}</code>
              </p>
            )}
          </div>

          {!ready ? (
            <div className="bg-white border border-slate-200 rounded-xl p-8 text-sm text-slate-500">
              Initializing local Web Crypto vault...
            </div>
          ) : (
            <>
              {view === 'sandbox' && (
                <div className="grid grid-cols-1 xl:grid-cols-[1fr_360px] gap-6 items-start">
                  <BrowserSandbox
                    unlocked={unlocked}
                    entries={entries}
                    settings={settings}
                    activeSiteId={activeSiteId}
                    onSelectSite={setActiveSiteId}
                    autofillSignal={autofillSignal}
                    onSaveCredential={handleSaveCredential}
                  />
                  <ExtensionPopup
                    unlocked={unlocked}
                    entries={entries}
                    activeDomain={activeSite.domain}
                    settings={settings}
                    isDemoPassword={isDemoPassword}
                    onUnlock={handleUnlock}
                    onLock={handleLock}
                    onDeleteEntry={handleDeleteEntry}
                    onAutofillEntry={(entry) =>
                      setAutofillSignal({ entry, nonce: Date.now() })
                    }
                    onUpdateSettings={handleUpdateSettings}
                  />
                </div>
              )}

              {view === 'vault' && (
                <VaultManager
                  unlocked={unlocked}
                  entries={entries}
                  payload={payload}
                  settings={settings}
                  isDemoPassword={isDemoPassword}
                  onUnlock={handleUnlock}
                  onLock={handleLock}
                  onSaveCredential={handleSaveCredential}
                  onRotatePassword={handleRotatePassword}
                  onDeleteEntry={handleDeleteEntry}
                />
              )}

              {view === 'extension' && (
                <ExtensionFilesView
                  settings={settings}
                  downloading={downloading}
                  lastDownloadedFile={lastDownloadedFile}
                  onDownloadZip={handleDownloadZip}
                />
              )}

              {view === 'security' && (
                <SecuritySettingsView
                  unlocked={unlocked}
                  settings={settings}
                  payload={payload}
                  onUpdateSettings={handleUpdateSettings}
                  onChangeMasterPassword={handleChangeMasterPassword}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
