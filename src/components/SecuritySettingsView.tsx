import { useState, type FormEvent } from 'react';
import { CheckCircle2, KeyRound, ShieldCheck } from 'lucide-react';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  generatePassword,
  isValidPin,
  sanitizePinInput,
} from '../lib/crypto';
import type { EncryptedVaultPayload, ExtensionSettings } from '../lib/types';
import { StrengthMeter } from './StrengthMeter';

interface SecuritySettingsViewProps {
  unlocked: boolean;
  settings: ExtensionSettings;
  payload: EncryptedVaultPayload | null;
  onUpdateSettings: (next: ExtensionSettings) => void;
  onChangePin: (
    currentPin: string,
    nextPin: string,
  ) => Promise<{ ok: boolean; error?: string }>;
}

export function SecuritySettingsView({
  unlocked,
  settings,
  payload,
  onUpdateSettings,
  onChangePin,
}: SecuritySettingsViewProps) {
  const [previewPassword, setPreviewPassword] = useState(() =>
    generatePassword(settings.generator),
  );

  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [rotateError, setRotateError] = useState('');
  const [rotateSuccess, setRotateSuccess] = useState('');
  const [rotating, setRotating] = useState(false);

  const updateGenerator = (patch: Partial<ExtensionSettings['generator']>) => {
    const nextGenerator = { ...settings.generator, ...patch };
    onUpdateSettings({ ...settings, generator: nextGenerator });
    setPreviewPassword(generatePassword(nextGenerator));
  };

  const handlePinChange = async (e: FormEvent) => {
    e.preventDefault();
    setRotateError('');
    setRotateSuccess('');

    if (!isValidPin(currentPin)) {
      setRotateError('Enter your current 4-digit PIN.');
      return;
    }
    if (!isValidPin(newPin)) {
      setRotateError('New PIN must be exactly 4 digits.');
      return;
    }
    if (newPin !== confirmPin) {
      setRotateError('New 4-digit PIN and confirmation do not match.');
      return;
    }

    setRotating(true);
    const result = await onChangePin(currentPin, newPin);
    setRotating(false);

    if (!result.ok) {
      setRotateError(result.error ?? 'Could not update 4-digit PIN.');
      return;
    }
    setCurrentPin('');
    setNewPin('');
    setConfirmPin('');
    setRotateSuccess('Vault re-encrypted with a fresh salt, IV, and new 4-digit PIN.');
  };

  const payloadBytes = payload ? new Blob([JSON.stringify(payload)]).size : 0;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
      {/* Extension Generator & Auto-Save Policy */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-900">
            Extension Generator & Auto-Save Defaults
          </h2>
          <p className="text-xs text-slate-600">
            Changes apply immediately to the Live Sandbox and are baked into your downloaded Chrome Extension ZIP.
          </p>
        </div>

        <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500">Live Sample</span>
            <button
              type="button"
              onClick={() => setPreviewPassword(generatePassword(settings.generator))}
              className="text-xs font-medium text-blue-700 hover:text-blue-800"
            >
              Regenerate
            </button>
          </div>
          <p className="font-mono text-sm text-slate-900 break-all">{previewPassword}</p>
          <StrengthMeter password={previewPassword} />
        </div>

        <div className="space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="sec-length" className="font-medium text-slate-700">
                Default Password Length
              </label>
              <span className="font-mono tabular-nums font-semibold text-slate-900">
                {settings.generator.length} characters
              </span>
            </div>
            <input
              id="sec-length"
              type="range"
              min={12}
              max={48}
              value={settings.generator.length}
              onChange={(e) => updateGenerator({ length: Number(e.target.value) })}
              className="w-full accent-blue-700"
            />
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs text-slate-700">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.generator.uppercase}
                onChange={(e) => updateGenerator({ uppercase: e.target.checked })}
                className="rounded accent-blue-700"
              />
              <span>Uppercase (A–Z)</span>
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.generator.lowercase}
                onChange={(e) => updateGenerator({ lowercase: e.target.checked })}
                className="rounded accent-blue-700"
              />
              <span>Lowercase (a–z)</span>
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.generator.numbers}
                onChange={(e) => updateGenerator({ numbers: e.target.checked })}
                className="rounded accent-blue-700"
              />
              <span>Numbers (0–9)</span>
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={settings.generator.symbols}
                onChange={(e) => updateGenerator({ symbols: e.target.checked })}
                className="rounded accent-blue-700"
              />
              <span>Symbols (!@#$%...)</span>
            </label>
            <label className="flex items-center gap-2 col-span-2">
              <input
                type="checkbox"
                checked={settings.generator.excludeAmbiguous}
                onChange={(e) =>
                  updateGenerator({ excludeAmbiguous: e.target.checked })
                }
                className="rounded accent-blue-700"
              />
              <span>Exclude ambiguous characters (I, l, 1, O, 0)</span>
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-slate-100">
            <div className="space-y-1.5">
              <label
                htmlFor="sec-autosave"
                className="block text-xs font-medium text-slate-700"
              >
                Auto-Save Mode
              </label>
              <select
                id="sec-autosave"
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
                htmlFor="sec-autolock"
                className="block text-xs font-medium text-slate-700"
              >
                Auto-Lock Timeout
              </label>
              <select
                id="sec-autolock"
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
          </div>
        </div>
      </section>

      {/* 4-Digit PIN Rotation & Encrypted Blob Inspector */}
      <div className="space-y-6">
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-blue-700" aria-hidden="true" />
            <h2 className="text-base font-bold text-slate-900">
              Change 4-Digit PIN
            </h2>
          </div>
          <p className="text-xs text-slate-600">
            Re-derives a fresh 256-bit AES key via PBKDF2-SHA256 from your new 4-digit PIN and re-encrypts every saved credential with a new salt and IV.
          </p>

          {!unlocked ? (
            <p className="text-xs font-medium text-amber-700">
              Unlock your vault first to change your 4-digit PIN.
            </p>
          ) : (
            <form onSubmit={handlePinChange} className="space-y-3" noValidate>
              <div className="space-y-1">
                <label
                  htmlFor="current-pin"
                  className="block text-xs font-medium text-slate-700"
                >
                  Current 4-Digit PIN
                </label>
                <input
                  id="current-pin"
                  type="password"
                  inputMode="numeric"
                  maxLength={4}
                  value={currentPin}
                  onChange={(e) => setCurrentPin(sanitizePinInput(e.target.value))}
                  placeholder="••••"
                  autoComplete="off"
                  className="w-full px-3 py-2 text-sm font-mono tracking-[0.4em] border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label
                    htmlFor="new-pin"
                    className="block text-xs font-medium text-slate-700"
                  >
                    New 4-Digit PIN
                  </label>
                  <input
                    id="new-pin"
                    type="password"
                    inputMode="numeric"
                    maxLength={4}
                    value={newPin}
                    onChange={(e) => setNewPin(sanitizePinInput(e.target.value))}
                    placeholder="••••"
                    autoComplete="off"
                    className="w-full px-3 py-2 text-sm font-mono tracking-[0.4em] border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="confirm-pin"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Confirm New PIN
                  </label>
                  <input
                    id="confirm-pin"
                    type="password"
                    inputMode="numeric"
                    maxLength={4}
                    value={confirmPin}
                    onChange={(e) => setConfirmPin(sanitizePinInput(e.target.value))}
                    placeholder="••••"
                    autoComplete="off"
                    className="w-full px-3 py-2 text-sm font-mono tracking-[0.4em] border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              {rotateError && (
                <p role="alert" className="text-xs font-medium text-red-700">
                  {rotateError}
                </p>
              )}

              {rotateSuccess && (
                <p className="text-xs font-medium text-emerald-700 flex items-center gap-1.5">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{rotateSuccess}</span>
                </p>
              )}

              <button
                type="submit"
                disabled={rotating}
                className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors disabled:opacity-60"
              >
                {rotating ? 'Re-encrypting...' : 'Update 4-Digit PIN'}
              </button>
            </form>
          )}
        </section>

        {/* Zero-Knowledge Encrypted Storage Inspector */}
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-700" aria-hidden="true" />
            <h2 className="text-base font-bold text-slate-900">
              Live Local Ciphertext Inspection
            </h2>
          </div>
          <p className="text-xs text-slate-600">
            Actual encrypted payload stored on disk. Plaintext passwords are never persisted; Chrome Extension export uses{' '}
            <span className="font-mono tabular-nums font-medium text-slate-800">
              {DEFAULT_PBKDF2_ITERATIONS.toLocaleString()}
            </span>{' '}
            PBKDF2 iterations.
          </p>

          {payload ? (
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs border-t border-slate-100 pt-3">
              <div>
                <dt className="text-slate-500">Algorithm</dt>
                <dd className="font-mono font-medium text-slate-900">
                  {payload.algorithm}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Key Derivation</dt>
                <dd className="font-mono font-medium text-slate-900 tabular-nums">
                  {payload.kdf} ({payload.iterations.toLocaleString()})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Salt (128-bit Base64)</dt>
                <dd className="font-mono text-slate-700 truncate">{payload.salt}</dd>
              </div>
              <div>
                <dt className="text-slate-500">IV / Nonce (96-bit Base64)</dt>
                <dd className="font-mono text-slate-700 truncate">{payload.iv}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-500 flex items-center justify-between">
                  <span>Authenticated Ciphertext</span>
                  <span className="font-mono tabular-nums">
                    {payloadBytes} bytes · {payload.entryCount} entries
                  </span>
                </dt>
                <dd className="mt-1 p-2.5 bg-slate-950 text-slate-200 font-mono text-[11px] rounded-lg break-all max-h-24 overflow-y-auto">
                  {payload.ciphertext}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-xs text-slate-500">Initializing encrypted vault...</p>
          )}
        </section>
      </div>
    </div>
  );
}
