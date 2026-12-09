import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { generatePassword } from '../lib/crypto';
import { SANDBOX_SITES } from '../lib/sandboxSites';
import type { ExtensionSettings, SandboxSite, VaultEntry } from '../lib/types';
import { StrengthMeter } from './StrengthMeter';

interface BrowserSandboxProps {
  unlocked: boolean;
  entries: VaultEntry[];
  settings: ExtensionSettings;
  activeSiteId: string;
  onSelectSite: (siteId: string) => void;
  autofillSignal: { entry: VaultEntry; nonce: number } | null;
  onSaveCredential: (input: {
    siteName: string;
    domain: string;
    url: string;
    username: string;
    password: string;
    autoSaved: boolean;
  }) => Promise<boolean>;
}

interface PendingSavePrompt {
  siteName: string;
  domain: string;
  url: string;
  username: string;
  password: string;
  status: 'prompt' | 'saved' | 'locked-error';
}

export function BrowserSandbox({
  unlocked,
  entries,
  settings,
  activeSiteId,
  onSelectSite,
  autofillSignal,
  onSaveCredential,
}: BrowserSandboxProps) {
  const site: SandboxSite =
    SANDBOX_SITES.find((s) => s.id === activeSiteId) ?? SANDBOX_SITES[0];

  const [mode, setMode] = useState<'signup' | 'login'>('signup');
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [formError, setFormError] = useState('');
  const [submittedMessage, setSubmittedMessage] = useState('');

  // Extension content script inline popover state
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [suggestedPassword, setSuggestedPassword] = useState(() =>
    generatePassword(settings.generator),
  );
  const [popoverLength, setPopoverLength] = useState(settings.generator.length);
  const [popoverSymbols, setPopoverSymbols] = useState(settings.generator.symbols);

  // Auto-save banner state
  const [savePrompt, setSavePrompt] = useState<PendingSavePrompt | null>(null);

  const domainMatches = entries.filter(
    (item) =>
      item.domain === site.domain || site.domain.endsWith(`.${item.domain}`),
  );

  // Sync popover generator defaults when global settings change
  useEffect(() => {
    setPopoverLength(settings.generator.length);
    setPopoverSymbols(settings.generator.symbols);
    setSuggestedPassword(generatePassword(settings.generator));
  }, [settings.generator]);

  // Reset form fields when switching sites or mode
  useEffect(() => {
    setFullName('');
    setUsername('');
    setPassword('');
    setConfirmPassword('');
    setFormError('');
    setSubmittedMessage('');
    setPopoverOpen(false);
    setSavePrompt(null);
  }, [activeSiteId, mode]);

  // Handle Autofill triggered from Extension Popup
  useEffect(() => {
    if (!autofillSignal) return;
    const { entry } = autofillSignal;
    if (entry.domain === site.domain) {
      setMode('login');
      setUsername(entry.username);
      setPassword(entry.password);
      setFormError('');
      setSubmittedMessage(`Autofilled saved credentials for ${entry.username}.`);
      setPopoverOpen(false);
    }
  }, [autofillSignal, site.domain]);

  const regenerateSuggestion = (
    length = popoverLength,
    symbols = popoverSymbols,
  ) => {
    setSuggestedPassword(
      generatePassword({
        ...settings.generator,
        length,
        symbols,
      }),
    );
  };

  const applyGeneratedPassword = () => {
    setPassword(suggestedPassword);
    if (mode === 'signup' && site.hasConfirmPassword) {
      setConfirmPassword(suggestedPassword);
    }
    setFormError('');
    setPopoverOpen(false);
  };

  const applySavedLogin = (entry: VaultEntry) => {
    setUsername(entry.username);
    setPassword(entry.password);
    setFormError('');
    setPopoverOpen(false);
  };

  const handleFormSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFormError('');
    setSubmittedMessage('');

    const cleanUser = username.trim();
    if (!cleanUser) {
      setFormError(`Please enter your ${site.usernameLabel.toLowerCase()}.`);
      return;
    }
    if (mode === 'signup' && !cleanUser.includes('@')) {
      setFormError('Please enter a valid email address.');
      return;
    }
    if (!password || password.length < 6) {
      setFormError('Password must be at least 6 characters.');
      return;
    }
    if (mode === 'signup' && site.hasConfirmPassword && password !== confirmPassword) {
      setFormError('Passwords do not match.');
      return;
    }

    const activeUrl = mode === 'signup' ? site.signupUrl : site.loginUrl;
    setSubmittedMessage(
      mode === 'signup'
        ? `Account created on ${site.name} as ${cleanUser}.`
        : `Signed in to ${site.name} as ${cleanUser}.`,
    );
    setPopoverOpen(false);

    // Check if identical credential already saved
    const alreadySaved = entries.some(
      (entry) =>
        entry.domain === site.domain &&
        entry.username.toLowerCase() === cleanUser.toLowerCase() &&
        entry.password === password,
    );
    if (alreadySaved && mode === 'login') {
      return;
    }

    if (settings.autoSaveMode === 'automatic' && unlocked) {
      const ok = await onSaveCredential({
        siteName: site.name,
        domain: site.domain,
        url: activeUrl,
        username: cleanUser,
        password,
        autoSaved: true,
      });
      setSavePrompt({
        siteName: site.name,
        domain: site.domain,
        url: activeUrl,
        username: cleanUser,
        password,
        status: ok ? 'saved' : 'locked-error',
      });
      return;
    }

    setSavePrompt({
      siteName: site.name,
      domain: site.domain,
      url: activeUrl,
      username: cleanUser,
      password,
      status: 'prompt',
    });
  };

  const handleConfirmAutoSave = async () => {
    if (!savePrompt) return;
    if (!unlocked) {
      setSavePrompt({ ...savePrompt, status: 'locked-error' });
      return;
    }
    const ok = await onSaveCredential({
      siteName: savePrompt.siteName,
      domain: savePrompt.domain,
      url: savePrompt.url,
      username: savePrompt.username,
      password: savePrompt.password,
      autoSaved: true,
    });
    setSavePrompt({
      ...savePrompt,
      status: ok ? 'saved' : 'locked-error',
    });
  };

  return (
    <section
      aria-label="Simulated Chrome Browser Sandbox"
      className="bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col"
    >
      {/* Browser Tab Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-3 pb-2 bg-slate-100/80 border-b border-slate-200">
        <div className="flex items-center gap-1 overflow-x-auto" role="tablist" aria-label="Test websites">
          {SANDBOX_SITES.map((item) => {
            const active = item.id === site.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onSelectSite(item.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-t-lg border-x border-t transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white border-slate-200 text-slate-900'
                    : 'bg-transparent border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-200/50'
                }`}
              >
                {item.name}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-1 p-0.5 bg-slate-200/70 rounded-lg shrink-0">
          <button
            type="button"
            onClick={() => setMode('signup')}
            className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === 'signup'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Create Account
          </button>
          <button
            type="button"
            onClick={() => setMode('login')}
            className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              mode === 'login'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Sign In
          </button>
        </div>
      </div>

      {/* Browser Address Bar */}
      <div className="flex items-center justify-between gap-3 px-4 py-2.5 bg-white border-b border-slate-200">
        <div className="flex items-center gap-2 flex-1 min-w-0 px-3 py-1.5 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-600">
          <Lock className="h-3.5 w-3.5 text-emerald-700 shrink-0" aria-hidden="true" />
          <span className="font-mono truncate">
            {mode === 'signup' ? site.signupUrl : site.loginUrl}
          </span>
        </div>

        <div className="flex items-center gap-2 text-xs text-slate-600 shrink-0">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-slate-900 text-white rounded-lg font-medium whitespace-nowrap">
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="tabular-nums">
              {unlocked ? `${domainMatches.length} saved` : 'Locked'}
            </span>
          </span>
        </div>
      </div>

      {/* Simulated Webpage Body */}
      <div className="relative p-5 sm:p-8 bg-slate-50/50 flex-1 min-h-[470px]">
        {/* Extension Auto-Save Prompt / Confirmation Banner (Docked cleanly above form, zero overlap) */}
        {savePrompt && (
          <div
            role="status"
            aria-live="polite"
            className="max-w-md mx-auto mb-5 bg-white border border-slate-300 rounded-xl shadow-sm p-4 space-y-3"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="flex h-6 w-6 items-center justify-center rounded-md bg-blue-700 text-white shrink-0">
                  {savePrompt.status === 'saved' ? (
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </span>
                <p className="text-sm font-semibold text-slate-900">
                  {savePrompt.status === 'saved'
                    ? 'Password encrypted & saved'
                    : `Save login for ${savePrompt.domain}?`}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSavePrompt(null)}
                aria-label="Dismiss save prompt"
                className="p-1 text-slate-400 hover:text-slate-700 rounded"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
              <span className="truncate font-medium text-slate-800">{savePrompt.username}</span>
              <span className="font-mono text-slate-500">
                {'•'.repeat(Math.min(savePrompt.password.length, 16))} · AES-256-GCM
              </span>
            </div>

            {savePrompt.status === 'locked-error' && (
              <p className="text-xs font-medium text-red-700">
                Vault is locked. Unlock the Keysmith popup on the right, then click Save to Vault.
              </p>
            )}

            {savePrompt.status !== 'saved' ? (
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setSavePrompt(null)}
                  className="flex-1 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors"
                >
                  Not Now
                </button>
                <button
                  type="button"
                  onClick={handleConfirmAutoSave}
                  className="flex-1 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors"
                >
                  Save to Vault
                </button>
              </div>
            ) : (
              <p className="text-xs font-medium text-emerald-700 flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Synced to local encrypted vault</span>
              </p>
            )}
          </div>
        )}

        {/* Mock Site Registration / Sign-In Card */}
        <div className="max-w-md mx-auto bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
              <Globe className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{site.domain}</span>
              <span aria-hidden="true">·</span>
              <span>{mode === 'signup' ? 'New account form' : 'Sign-in form'}</span>
            </div>
            <h2 className="text-lg font-bold text-slate-900">
              {mode === 'signup' ? site.headline : `Sign in to ${site.name}`}
            </h2>
            <p className="text-sm text-slate-600">{site.subheadline}</p>
          </div>

          <form onSubmit={handleFormSubmit} className="space-y-4" noValidate>
            {mode === 'signup' && site.hasFullName && (
              <div className="space-y-1.5">
                <label
                  htmlFor="sandbox-full-name"
                  className="block text-xs font-medium text-slate-700"
                >
                  Full name
                </label>
                <input
                  id="sandbox-full-name"
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Chen"
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                />
              </div>
            )}

            <div className="space-y-1.5">
              <label
                htmlFor="sandbox-username"
                className="block text-xs font-medium text-slate-700"
              >
                {site.usernameLabel}
              </label>
              <input
                id="sandbox-username"
                type="email"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={site.usernamePlaceholder}
                className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
              />
            </div>

            {/* Password field with inline Keysmith Content-Script Trigger & Popover */}
            <div className="space-y-1.5 relative">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="sandbox-password"
                  className="block text-xs font-medium text-slate-700"
                >
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => {
                    if (!popoverOpen && mode === 'signup') {
                      regenerateSuggestion();
                    }
                    setPopoverOpen((prev) => !prev);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
                >
                  <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {mode === 'signup' ? 'Generate strong password' : 'Autofill saved login'}
                  </span>
                </button>
              </div>

              <div className="relative">
                <input
                  id="sandbox-password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onFocus={() => {
                    if (
                      settings.autofillOnFocus &&
                      !password &&
                      mode === 'signup'
                    ) {
                      setPopoverOpen(true);
                    }
                  }}
                  placeholder={
                    mode === 'signup'
                      ? 'Create password'
                      : 'Enter your password'
                  }
                  className="w-full pl-3 pr-20 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                />
                <div className="absolute right-1.5 top-1/2 -translate-y-1/2 flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="p-1.5 text-slate-500 hover:text-slate-900 rounded"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (!popoverOpen && mode === 'signup') {
                        regenerateSuggestion();
                      }
                      setPopoverOpen((prev) => !prev);
                    }}
                    aria-label={
                      mode === 'signup'
                        ? 'Open Keysmith password generator'
                        : 'Open Keysmith saved logins'
                    }
                    className="p-1.5 text-blue-700 hover:bg-blue-50 rounded"
                  >
                    <KeyRound className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              </div>

              {password && mode === 'signup' && (
                <div className="pt-1">
                  <StrengthMeter password={password} compact />
                </div>
              )}

              {/* Inline Shadow-DOM-Style Extension Popover */}
              {popoverOpen && (
                <div
                  role="dialog"
                  aria-label="Keysmith Inline Password Suggestion"
                  className="mt-2 bg-white border border-slate-300 rounded-xl shadow-lg p-4 space-y-3 z-10 relative"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="flex h-5 w-5 items-center justify-center rounded bg-slate-900 text-white">
                        <KeyRound className="h-3 w-3" aria-hidden="true" />
                      </span>
                      <span className="text-xs font-semibold text-slate-900">
                        Keysmith ·{' '}
                        {mode === 'signup' ? 'Suggested Password' : `Saved for ${site.domain}`}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setPopoverOpen(false)}
                      aria-label="Close Keysmith suggestion"
                      className="p-1 text-slate-400 hover:text-slate-700 rounded"
                    >
                      <X className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>

                  {mode === 'login' ? (
                    <div className="space-y-2">
                      {!unlocked ? (
                        <p className="text-xs text-slate-600">
                          Unlock the Keysmith popup on the right to view saved logins for{' '}
                          <span className="font-medium text-slate-900">{site.domain}</span>.
                        </p>
                      ) : domainMatches.length === 0 ? (
                        <p className="text-xs text-slate-600">
                          No saved login for {site.domain} yet. Switch to Create Account to generate and save one.
                        </p>
                      ) : (
                        <ul className="space-y-1.5">
                          {domainMatches.map((item) => (
                            <li key={item.id}>
                              <button
                                type="button"
                                onClick={() => applySavedLogin(item)}
                                className="w-full text-left px-3 py-2 text-xs bg-slate-50 hover:bg-blue-50 border border-slate-200 hover:border-blue-300 rounded-lg transition-colors flex items-center justify-between gap-2"
                              >
                                <span className="font-medium text-slate-900 truncate">
                                  {item.username}
                                </span>
                                <span className="text-blue-700 font-semibold shrink-0">
                                  Fill
                                </span>
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ) : (
                    <>
                      <div
                        data-testid="suggested-password-preview"
                        className="p-2.5 bg-slate-50 border border-slate-200 rounded-lg font-mono text-xs text-slate-900 break-all"
                      >
                        {suggestedPassword}
                      </div>

                      <StrengthMeter password={suggestedPassword} compact />

                      <div className="flex items-center justify-between gap-4 text-xs">
                        <label className="flex items-center gap-2 text-slate-700 flex-1">
                          <span className="whitespace-nowrap">Length</span>
                          <input
                            type="range"
                            min={12}
                            max={36}
                            value={popoverLength}
                            aria-label="Suggested password length"
                            onChange={(e) => {
                              const nextLen = Number(e.target.value);
                              setPopoverLength(nextLen);
                              regenerateSuggestion(nextLen, popoverSymbols);
                            }}
                            className="w-full accent-blue-700"
                          />
                          <span className="font-mono tabular-nums font-medium w-5 text-right">
                            {popoverLength}
                          </span>
                        </label>
                        <label className="flex items-center gap-1.5 text-slate-700 shrink-0">
                          <input
                            type="checkbox"
                            checked={popoverSymbols}
                            onChange={(e) => {
                              setPopoverSymbols(e.target.checked);
                              regenerateSuggestion(popoverLength, e.target.checked);
                            }}
                            className="rounded accent-blue-700"
                          />
                          <span>Symbols</span>
                        </label>
                      </div>

                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => regenerateSuggestion()}
                          className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors"
                        >
                          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Regenerate</span>
                        </button>
                        <button
                          type="button"
                          onClick={applyGeneratedPassword}
                          className="flex-1 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-lg transition-colors"
                        >
                          Use Password
                        </button>
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>

            {mode === 'signup' && site.hasConfirmPassword && (
              <div className="space-y-1.5">
                <label
                  htmlFor="sandbox-confirm-password"
                  className="block text-xs font-medium text-slate-700"
                >
                  Confirm password
                </label>
                <input
                  id="sandbox-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                />
              </div>
            )}

            {formError && (
              <p role="alert" className="text-xs font-medium text-red-700">
                {formError}
              </p>
            )}

            {submittedMessage && (
              <p className="text-xs font-medium text-emerald-700 flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{submittedMessage}</span>
              </p>
            )}

            <button
              type="submit"
              className="w-full px-4 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors"
            >
              {mode === 'signup' ? 'Create Account' : 'Sign In'}
            </button>
          </form>
        </div>
      </div>
    </section>
  );
}
