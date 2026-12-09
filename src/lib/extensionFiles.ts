import { DEFAULT_PBKDF2_ITERATIONS } from './crypto';
import type { ExtensionFile, ExtensionSettings } from './types';

export function buildExtensionFiles(settings: ExtensionSettings): ExtensionFile[] {
  const manifestJson = JSON.stringify(
    {
      manifest_version: 3,
      name: 'Keysmith Password Vault',
      version: '1.0.0',
      description:
        'Generates high-entropy passwords when creating accounts online and auto-saves them in a local AES-256-GCM encrypted vault.',
      permissions: ['storage', 'alarms', 'activeTab', 'clipboardWrite'],
      action: {
        default_popup: 'popup.html',
        default_title: 'Keysmith Password Vault',
        default_icon: {
          '16': 'icons/icon16.png',
          '48': 'icons/icon48.png',
          '128': 'icons/icon128.png',
        },
      },
      icons: {
        '16': 'icons/icon16.png',
        '48': 'icons/icon48.png',
        '128': 'icons/icon128.png',
      },
      background: {
        service_worker: 'background.js',
        type: 'module',
      },
      content_scripts: [
        {
          matches: ['<all_urls>'],
          js: ['content.js'],
          run_at: 'document_idle',
        },
      ],
    },
    null,
    2,
  );

  const cryptoJs = `// Keysmith Cryptographic Core — Web Crypto API (AES-256-GCM + PBKDF2-SHA256)
export const PBKDF2_ITERATIONS = ${DEFAULT_PBKDF2_ITERATIONS};

export const DEFAULT_SETTINGS = ${JSON.stringify(settings, null, 2)};

const LOWER_FULL = 'abcdefghijklmnopqrstuvwxyz';
const LOWER_CLEAR = 'abcdefghjkmnpqrstuvwxyz';
const UPPER_FULL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const UPPER_CLEAR = 'ABCDEFGHJKMNPQRSTUVWXYZ';
const NUM_FULL = '0123456789';
const NUM_CLEAR = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}?';

export function secureRandomInt(max) {
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % max);
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value > limit);
  return value % max;
}

export function generatePassword(opts = DEFAULT_SETTINGS.generator) {
  const length = Math.max(8, Math.min(64, Math.floor(opts.length || 20)));
  const pools = [];
  if (opts.lowercase !== false) pools.push(opts.excludeAmbiguous ? LOWER_CLEAR : LOWER_FULL);
  if (opts.uppercase !== false) pools.push(opts.excludeAmbiguous ? UPPER_CLEAR : UPPER_FULL);
  if (opts.numbers !== false) pools.push(opts.excludeAmbiguous ? NUM_CLEAR : NUM_FULL);
  if (opts.symbols) pools.push(SYMBOLS);
  if (pools.length === 0) pools.push(LOWER_CLEAR);

  const combined = pools.join('');
  const chars = [];
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomInt(pool.length)]);
    }
  }
  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function estimateEntropy(password) {
  if (!password) return { bits: 0, label: 'Empty' };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  const bits = Math.round(password.length * Math.log2(Math.max(pool, 1)));
  const label = bits < 45 ? 'Weak' : bits < 65 ? 'Fair' : bits < 96 ? 'Strong' : 'Very Strong';
  return { bits, label };
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function isValidPin(pin) {
  return /^\\d{4}$/.test(String(pin || ''));
}

async function deriveKey(pin, salt, iterations) {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(pin),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptVault(entries, pin) {
  if (!isValidPin(pin)) throw new Error('PIN must be exactly 4 digits.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pin, salt, PBKDF2_ITERATIONS);
  const encoded = new TextEncoder().encode(JSON.stringify(entries));
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);

  return {
    version: 1,
    algorithm: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipher)),
    updatedAt: new Date().toISOString(),
    entryCount: entries.length,
  };
}

export async function decryptVault(payload, pin) {
  if (!isValidPin(pin)) throw new Error('Enter a valid 4-digit PIN.');
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const cipher = base64ToBytes(payload.ciphertext);
  const key = await deriveKey(pin, salt, payload.iterations || PBKDF2_ITERATIONS);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return JSON.parse(new TextDecoder().decode(plain));
}
`;

  const backgroundJs = `// Keysmith Manifest V3 Background Service Worker
import {
  DEFAULT_SETTINGS,
  decryptVault,
  encryptVault,
  generatePassword,
  isValidPin,
} from './crypto.js';

const STORAGE_VAULT_KEY = 'keysmith_vault_v1';
const STORAGE_SETTINGS_KEY = 'keysmith_settings_v1';
const SESSION_KEY = 'keysmith_session_secret';
const LOCK_ALARM = 'keysmith_auto_lock';

async function getSettings() {
  const data = await chrome.storage.local.get(STORAGE_SETTINGS_KEY);
  return { ...DEFAULT_SETTINGS, ...(data[STORAGE_SETTINGS_KEY] || {}) };
}

async function getVaultPayload() {
  const data = await chrome.storage.local.get(STORAGE_VAULT_KEY);
  return data[STORAGE_VAULT_KEY] || null;
}

async function getSessionSecret() {
  const data = await chrome.storage.session.get(SESSION_KEY);
  return data[SESSION_KEY] || null;
}

async function scheduleAutoLock() {
  const settings = await getSettings();
  await chrome.alarms.clear(LOCK_ALARM);
  if (settings.autoLockMinutes > 0) {
    chrome.alarms.create(LOCK_ALARM, { delayInMinutes: settings.autoLockMinutes });
  }
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === LOCK_ALARM) {
    await chrome.storage.session.remove(SESSION_KEY);
    chrome.action.setBadgeText({ text: '' });
  }
});

function normalizeDomain(raw) {
  try {
    const url = new URL(raw.includes('://') ? raw : 'https://' + raw);
    return url.hostname.replace(/^www\\./, '').toLowerCase();
  } catch {
    return (raw || '').toLowerCase().replace(/^www\\./, '');
  }
}

async function readUnlockedEntries() {
  const secret = await getSessionSecret();
  const payload = await getVaultPayload();
  if (!secret || !payload) return null;
  try {
    return await decryptVault(payload, secret);
  } catch {
    await chrome.storage.session.remove(SESSION_KEY);
    return null;
  }
}

async function writeEncryptedEntries(entries, masterPassword) {
  const payload = await encryptVault(entries, masterPassword);
  await chrome.storage.local.set({ [STORAGE_VAULT_KEY]: payload });
  return payload;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  handleMessage(message)
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err.message || 'Operation failed' }));
  return true;
});

async function handleMessage(msg) {
  const settings = await getSettings();

  switch (msg.type) {
    case 'GET_STATUS': {
      const payload = await getVaultPayload();
      const entries = await readUnlockedEntries();
      return {
        ok: true,
        initialized: Boolean(payload),
        unlocked: Array.isArray(entries),
        entries: entries || [],
        entryCount: payload ? payload.entryCount : 0,
        settings,
      };
    }

    case 'SETUP_VAULT': {
      if (!isValidPin(msg.pin)) {
        return { ok: false, error: 'PIN must be exactly 4 digits.' };
      }
      await writeEncryptedEntries([], msg.pin);
      await chrome.storage.session.set({ [SESSION_KEY]: msg.pin });
      await scheduleAutoLock();
      return { ok: true, entries: [], settings };
    }

    case 'UNLOCK_VAULT': {
      const payload = await getVaultPayload();
      if (!payload) return { ok: false, error: 'Vault not initialized yet.' };
      if (!isValidPin(msg.pin)) {
        return { ok: false, error: 'Enter a valid 4-digit PIN.' };
      }
      const entries = await decryptVault(payload, msg.pin);
      await chrome.storage.session.set({ [SESSION_KEY]: msg.pin });
      await scheduleAutoLock();
      return { ok: true, entries, settings };
    }

    case 'LOCK_VAULT': {
      await chrome.storage.session.remove(SESSION_KEY);
      await chrome.alarms.clear(LOCK_ALARM);
      chrome.action.setBadgeText({ text: '' });
      return { ok: true };
    }

    case 'GENERATE_PASSWORD': {
      const opts = { ...settings.generator, ...(msg.options || {}) };
      return { ok: true, password: generatePassword(opts), settings };
    }

    case 'GET_DOMAIN_MATCHES': {
      const domain = normalizeDomain(msg.domain || '');
      const entries = await readUnlockedEntries();
      if (!entries) {
        return { ok: true, unlocked: false, matches: [], settings };
      }
      const matches = entries.filter(
        (e) => e.domain === domain || domain.endsWith('.' + e.domain),
      );
      return { ok: true, unlocked: true, matches, settings };
    }

    case 'SAVE_CREDENTIAL': {
      const secret = await getSessionSecret();
      const entries = await readUnlockedEntries();
      if (!secret || !entries) {
        return { ok: false, locked: true, error: 'Unlock Keysmith popup to save credentials.' };
      }
      const domain = normalizeDomain(msg.domain || msg.url || '');
      const username = (msg.username || '').trim();
      const password = msg.password || '';
      if (!domain || !password) {
        return { ok: false, error: 'Domain and password are required.' };
      }
      const now = new Date().toISOString();
      const existingIdx = entries.findIndex(
        (e) => e.domain === domain && e.username.toLowerCase() === username.toLowerCase(),
      );
      if (existingIdx >= 0) {
        entries[existingIdx] = {
          ...entries[existingIdx],
          password,
          url: msg.url || entries[existingIdx].url,
          updatedAt: now,
          autoSaved: Boolean(msg.autoSaved),
        };
      } else {
        entries.unshift({
          id: crypto.randomUUID(),
          siteName: msg.siteName || domain,
          domain,
          url: msg.url || 'https://' + domain,
          username: username || 'account@' + domain,
          password,
          createdAt: now,
          updatedAt: now,
          autoSaved: Boolean(msg.autoSaved),
        });
      }
      await writeEncryptedEntries(entries, secret);
      await scheduleAutoLock();
      return { ok: true, entries };
    }

    case 'DELETE_CREDENTIAL': {
      const secret = await getSessionSecret();
      const entries = await readUnlockedEntries();
      if (!secret || !entries) return { ok: false, error: 'Vault is locked.' };
      const next = entries.filter((e) => e.id !== msg.id);
      await writeEncryptedEntries(next, secret);
      return { ok: true, entries: next };
    }

    case 'UPDATE_SETTINGS': {
      const next = { ...settings, ...(msg.settings || {}) };
      await chrome.storage.local.set({ [STORAGE_SETTINGS_KEY]: next });
      await scheduleAutoLock();
      return { ok: true, settings: next };
    }

    case 'EXPORT_VAULT': {
      const payload = await getVaultPayload();
      return { ok: true, payload };
    }

    default:
      return { ok: false, error: 'Unknown message type.' };
  }
}
`;

  const contentJs = `// Keysmith Content Script — Signup Detection, Inline Password Generator & Auto-Save
(() => {
  if (window.__keysmithInjected) return;
  window.__keysmithInjected = true;

  const ATTACHED_ATTR = 'data-keysmith-bound';
  let activePopover = null;
  let activeBanner = null;

  function setNativeValue(input, value) {
    const descriptor = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype,
      'value',
    );
    if (descriptor && descriptor.set) {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function isSignupContext(form, passwordInput) {
    const ac = (passwordInput.getAttribute('autocomplete') || '').toLowerCase();
    if (ac === 'new-password') return true;
    const container = form || document;
    const passwordInputs = container.querySelectorAll('input[type="password"]');
    if (passwordInputs.length >= 2) return true;
    const urlText = (location.pathname + ' ' + document.title).toLowerCase();
    return /(sign[-_ ]?up|register|create[-_ ]?account|join|onboarding)/.test(urlText);
  }

  function findUsernameInput(form) {
    const scope = form || document;
    const candidates = scope.querySelectorAll(
      'input[type="email"], input[autocomplete="username"], input[autocomplete="email"], input[name*="email" i], input[name*="user" i], input[type="text"]',
    );
    for (const el of candidates) {
      if (el.offsetParent !== null && !el.disabled && !el.readOnly) {
        return el;
      }
    }
    return null;
  }

  function removePopover() {
    if (activePopover) {
      activePopover.remove();
      activePopover = null;
    }
  }

  function removeBanner() {
    if (activeBanner) {
      activeBanner.remove();
      activeBanner = null;
    }
  }

  async function openInlinePopover(passwordInput, form) {
    removePopover();
    const signup = isSignupContext(form, passwordInput);
    const rect = passwordInput.getBoundingClientRect();

    const host = document.createElement('div');
    host.style.position = 'fixed';
    host.style.top = Math.min(rect.bottom + 8, window.innerHeight - 240) + 'px';
    host.style.left = Math.max(12, Math.min(rect.left, window.innerWidth - 332)) + 'px';
    host.style.zIndex = '2147483647';
    const shadow = host.attachShadow({ mode: 'open' });

    const genRes = await chrome.runtime.sendMessage({ type: 'GENERATE_PASSWORD' });
    const matchRes = await chrome.runtime.sendMessage({
      type: 'GET_DOMAIN_MATCHES',
      domain: location.hostname,
    });

    let currentPassword = genRes && genRes.password ? genRes.password : '';
    const matches = (matchRes && matchRes.matches) || [];

    shadow.innerHTML = \`
      <style>
        .ks-card {
          width: 316px;
          background: #ffffff;
          color: #0f172a;
          border: 1px solid #cbd5e1;
          border-radius: 10px;
          box-shadow: 0 12px 28px rgba(15, 23, 42, 0.16);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          padding: 14px;
          box-sizing: border-box;
        }
        .ks-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          margin-bottom: 10px;
          font-size: 13px;
          font-weight: 600;
        }
        .ks-close {
          border: none;
          background: transparent;
          color: #64748b;
          cursor: pointer;
          font-size: 16px;
          line-height: 1;
        }
        .ks-pwd {
          font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
          font-size: 13px;
          background: #f8fafc;
          border: 1px solid #e2e8f0;
          border-radius: 6px;
          padding: 10px;
          word-break: break-all;
          margin-bottom: 10px;
        }
        .ks-actions {
          display: flex;
          gap: 8px;
        }
        .ks-btn {
          flex: 1;
          padding: 8px 10px;
          border-radius: 6px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          border: 1px solid #cbd5e1;
          background: #ffffff;
          color: #0f172a;
        }
        .ks-btn-primary {
          background: #1d4ed8;
          border-color: #1d4ed8;
          color: #ffffff;
        }
        .ks-list {
          display: flex;
          flex-direction: column;
          gap: 6px;
          margin-bottom: 10px;
        }
        .ks-item {
          text-align: left;
          padding: 8px 10px;
          border: 1px solid #e2e8f0;
          border-radius: 6px;
          background: #f8fafc;
          cursor: pointer;
          font-size: 12px;
        }
        .ks-item:hover {
          background: #eff6ff;
          border-color: #93c5fd;
        }
      </style>
      <div class="ks-card">
        <div class="ks-head">
          <span>Keysmith · \${signup ? 'Generate Password' : 'Saved Logins'}</span>
          <button class="ks-close" id="ks-close" aria-label="Close">×</button>
        </div>
        \${
          !signup && matches.length > 0
            ? '<div class="ks-list" id="ks-matches"></div>'
            : ''
        }
        <div class="ks-pwd" id="ks-pwd"></div>
        <div class="ks-actions">
          <button class="ks-btn" id="ks-regen">Regenerate</button>
          <button class="ks-btn ks-btn-primary" id="ks-use">Use Password</button>
        </div>
      </div>
    \`;

    const pwdEl = shadow.getElementById('ks-pwd');
    pwdEl.textContent = currentPassword;

    const matchesBox = shadow.getElementById('ks-matches');
    if (matchesBox) {
      for (const item of matches) {
        const btn = document.createElement('button');
        btn.className = 'ks-item';
        btn.textContent = item.username + ' · Fill saved password';
        btn.addEventListener('click', () => {
          const userEl = findUsernameInput(form);
          if (userEl && !userEl.value) setNativeValue(userEl, item.username);
          setNativeValue(passwordInput, item.password);
          removePopover();
        });
        matchesBox.appendChild(btn);
      }
    }

    shadow.getElementById('ks-close').addEventListener('click', removePopover);
    shadow.getElementById('ks-regen').addEventListener('click', async () => {
      const next = await chrome.runtime.sendMessage({ type: 'GENERATE_PASSWORD' });
      if (next && next.password) {
        currentPassword = next.password;
        pwdEl.textContent = currentPassword;
      }
    });
    shadow.getElementById('ks-use').addEventListener('click', () => {
      const scope = form || document;
      const allPwds = scope.querySelectorAll('input[type="password"]');
      if (allPwds.length >= 2 && signup) {
        allPwds.forEach((el) => setNativeValue(el, currentPassword));
      } else {
        setNativeValue(passwordInput, currentPassword);
      }
      removePopover();
    });

    document.documentElement.appendChild(host);
    activePopover = host;
  }

  function showSaveBanner(domain, username, password, autoSaved) {
    removeBanner();
    const host = document.createElement('div');
    host.style.position = 'fixed';
    host.style.top = '16px';
    host.style.right = '16px';
    host.style.zIndex = '2147483647';
    const shadow = host.attachShadow({ mode: 'open' });

    shadow.innerHTML = \`
      <style>
        .ks-banner {
          width: 340px;
          background: #ffffff;
          color: #0f172a;
          border: 1px solid #cbd5e1;
          border-radius: 10px;
          box-shadow: 0 14px 32px rgba(15, 23, 42, 0.18);
          padding: 16px;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }
        .ks-title { font-size: 14px; font-weight: 600; margin: 0 0 4px; }
        .ks-sub { font-size: 12px; color: #475569; margin: 0 0 12px; }
        .ks-row { display: flex; gap: 8px; }
        .ks-btn {
          flex: 1; padding: 8px 12px; border-radius: 6px; font-size: 12px;
          font-weight: 600; cursor: pointer; border: 1px solid #cbd5e1; background: #fff;
        }
        .ks-primary { background: #1d4ed8; border-color: #1d4ed8; color: #fff; }
      </style>
      <div class="ks-banner">
        <p class="ks-title" id="ks-title"></p>
        <p class="ks-sub" id="ks-sub"></p>
        <div class="ks-row" id="ks-row"></div>
      </div>
    \`;

    const title = shadow.getElementById('ks-title');
    const sub = shadow.getElementById('ks-sub');
    const row = shadow.getElementById('ks-row');

    if (autoSaved) {
      title.textContent = 'Password encrypted & saved';
      sub.textContent = domain + ' · ' + username;
      setTimeout(removeBanner, 4500);
    } else {
      title.textContent = 'Save login to Keysmith Vault?';
      sub.textContent = domain + ' · ' + username;
      const dismissBtn = document.createElement('button');
      dismissBtn.className = 'ks-btn';
      dismissBtn.textContent = 'Not Now';
      dismissBtn.addEventListener('click', removeBanner);

      const saveBtn = document.createElement('button');
      saveBtn.className = 'ks-btn ks-primary';
      saveBtn.textContent = 'Save to Vault';
      saveBtn.addEventListener('click', async () => {
        const res = await chrome.runtime.sendMessage({
          type: 'SAVE_CREDENTIAL',
          domain,
          url: location.href,
          siteName: document.title.split(/[|\\-—]/)[0].trim() || domain,
          username,
          password,
          autoSaved: true,
        });
        if (res && res.ok) {
          title.textContent = 'Saved in encrypted vault';
          row.remove();
          setTimeout(removeBanner, 2500);
        } else {
          sub.textContent = (res && res.error) || 'Unlock Keysmith popup first.';
        }
      });
      row.append(dismissBtn, saveBtn);
    }

    document.documentElement.appendChild(host);
    activeBanner = host;
  }

  function attachToPasswordInput(input) {
    if (input.hasAttribute(ATTACHED_ATTR)) return;
    input.setAttribute(ATTACHED_ATTR, '1');
    const form = input.closest('form');

    input.addEventListener('focus', () => {
      if (!input.value && isSignupContext(form, input)) {
        openInlinePopover(input, form);
      }
    });

    input.addEventListener('dblclick', () => openInlinePopover(input, form));

    if (form && !form.hasAttribute(ATTACHED_ATTR)) {
      form.setAttribute(ATTACHED_ATTR, '1');
      form.addEventListener('submit', async () => {
        const pwEl = form.querySelector('input[type="password"]');
        if (!pwEl || !pwEl.value) return;
        const userEl = findUsernameInput(form);
        const username = userEl && userEl.value ? userEl.value.trim() : 'account@' + location.hostname;
        const status = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
        const domain = location.hostname.replace(/^www\\./, '');

        if (status && status.unlocked && status.settings && status.settings.autoSaveMode === 'automatic') {
          const res = await chrome.runtime.sendMessage({
            type: 'SAVE_CREDENTIAL',
            domain,
            url: location.href,
            siteName: document.title.split(/[|\\-—]/)[0].trim() || domain,
            username,
            password: pwEl.value,
            autoSaved: true,
          });
          if (res && res.ok) {
            showSaveBanner(domain, username, pwEl.value, true);
            return;
          }
        }
        showSaveBanner(domain, username, pwEl.value, false);
      });
    }
  }

  function scan() {
    document.querySelectorAll('input[type="password"]').forEach(attachToPasswordInput);
  }

  scan();
  const observer = new MutationObserver(scan);
  observer.observe(document.documentElement, { childList: true, subtree: true });
})();
`;

  const popupHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Keysmith Password Vault</title>
    <link rel="stylesheet" href="popup.css" />
  </head>
  <body>
    <header class="header">
      <div class="brand">Keysmith</div>
      <button id="lock-btn" class="ghost-btn hidden">Lock</button>
    </header>

    <main id="auth-view" class="panel hidden">
      <h1 id="auth-title" class="title">Enter 4-Digit PIN</h1>
      <p id="auth-subtitle" class="subtitle">Unlock your locally encrypted vault with your 4-digit PIN code.</p>
      <form id="auth-form" class="stack">
        <label class="label" for="pin-code">4-Digit PIN</label>
        <input id="pin-code" type="password" inputmode="numeric" pattern="[0-9]{4}" maxlength="4" placeholder="••••" class="input pin-input" required autocomplete="off" />
        <p id="auth-error" class="error hidden"></p>
        <button type="submit" id="auth-submit" class="primary-btn">Unlock</button>
      </form>
    </main>

    <main id="vault-view" class="hidden">
      <nav class="tabs" role="tablist">
        <button class="tab active" data-tab="vault">Vault</button>
        <button class="tab" data-tab="generator">Generator</button>
        <button class="tab" data-tab="settings">Settings</button>
      </nav>

      <section id="tab-vault" class="panel">
        <input id="search-input" type="search" class="input" placeholder="Search domains or emails..." />
        <div id="entries-list" class="entries"></div>
      </section>

      <section id="tab-generator" class="panel hidden">
        <div class="gen-output" id="gen-preview"></div>
        <div class="row-between meta">
          <span id="gen-entropy"></span>
          <span id="gen-length-label"></span>
        </div>
        <input id="gen-length" type="range" min="12" max="48" value="${settings.generator.length}" class="slider" />
        <div class="row">
          <button id="gen-refresh" class="secondary-btn">Regenerate</button>
          <button id="gen-copy" class="primary-btn">Copy Password</button>
        </div>
      </section>

      <section id="tab-settings" class="panel hidden stack">
        <label class="label" for="autosave-select">Account Creation Auto-Save</label>
        <select id="autosave-select" class="input">
          <option value="prompt">Ask before saving (Recommended)</option>
          <option value="automatic">Save automatically on signup</option>
        </select>
        <label class="label" for="autolock-select">Auto-Lock Vault Timeout</label>
        <select id="autolock-select" class="input">
          <option value="5">5 minutes</option>
          <option value="15">15 minutes</option>
          <option value="60">1 hour</option>
        </select>
        <button id="export-btn" class="secondary-btn">Export Encrypted Backup (.json)</button>
      </section>
    </main>

    <script type="module" src="popup.js"></script>
  </body>
</html>
`;

  const popupCss = `* { box-sizing: border-box; }
body {
  width: 360px;
  min-height: 440px;
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  background: #f8fafc;
  color: #0f172a;
}
.hidden { display: none !important; }
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 16px;
  background: #ffffff;
  border-bottom: 1px solid #e2e8f0;
}
.brand { font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
.ghost-btn {
  background: transparent;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.tabs {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  background: #ffffff;
  border-bottom: 1px solid #e2e8f0;
}
.tab {
  border: none;
  background: transparent;
  padding: 10px;
  font-size: 13px;
  font-weight: 600;
  color: #64748b;
  cursor: pointer;
  border-bottom: 2px solid transparent;
}
.tab.active { color: #1d4ed8; border-bottom-color: #1d4ed8; }
.panel { padding: 16px; }
.stack { display: flex; flex-direction: column; gap: 10px; }
.title { font-size: 17px; margin: 0 0 4px; }
.subtitle { font-size: 13px; color: #475569; margin: 0 0 14px; }
.label { font-size: 12px; font-weight: 600; color: #334155; }
.input {
  width: 100%;
  padding: 9px 11px;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font-size: 13px;
  background: #ffffff;
}
.pin-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 20px;
  letter-spacing: 0.45em;
  text-align: center;
}
.primary-btn {
  background: #1d4ed8;
  color: #ffffff;
  border: none;
  border-radius: 7px;
  padding: 9px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.secondary-btn {
  background: #ffffff;
  color: #0f172a;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  padding: 9px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.error { color: #b91c1c; font-size: 12px; margin: 0; }
.entries { display: flex; flex-direction: column; gap: 8px; margin-top: 12px; max-height: 290px; overflow-y: auto; }
.entry {
  background: #ffffff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
.entry-domain { font-size: 13px; font-weight: 600; }
.entry-user { font-size: 12px; color: #64748b; }
.entry-actions { display: flex; gap: 6px; }
.mini-btn {
  border: 1px solid #cbd5e1;
  background: #ffffff;
  border-radius: 5px;
  padding: 4px 8px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}
.gen-output {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 14px;
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  padding: 12px;
  word-break: break-all;
  margin-bottom: 10px;
}
.row { display: flex; gap: 8px; margin-top: 12px; }
.row > * { flex: 1; }
.row-between { display: flex; justify-content: space-between; font-size: 12px; color: #475569; margin-bottom: 8px; }
.slider { width: 100%; }
`;

  const popupJs = `import { estimateEntropy, generatePassword } from './crypto.js';

const authView = document.getElementById('auth-view');
const vaultView = document.getElementById('vault-view');
const lockBtn = document.getElementById('lock-btn');
const authTitle = document.getElementById('auth-title');
const authSubtitle = document.getElementById('auth-subtitle');
const authForm = document.getElementById('auth-form');
const authError = document.getElementById('auth-error');
const authSubmit = document.getElementById('auth-submit');
const pinInput = document.getElementById('pin-code');
const searchInput = document.getElementById('search-input');
const entriesList = document.getElementById('entries-list');
const genPreview = document.getElementById('gen-preview');
const genEntropy = document.getElementById('gen-entropy');
const genLengthLabel = document.getElementById('gen-length-label');
const genLength = document.getElementById('gen-length');
const autoSaveSelect = document.getElementById('autosave-select');
const autoLockSelect = document.getElementById('autolock-select');

let state = { initialized: false, unlocked: false, entries: [], settings: null };
let generatedPwd = '';

pinInput.addEventListener('input', () => {
  pinInput.value = pinInput.value.replace(/\\D/g, '').slice(0, 4);
});

async function init() {
  const res = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });
  state = res;
  renderState();
}

function renderState() {
  if (!state.unlocked) {
    vaultView.classList.add('hidden');
    lockBtn.classList.add('hidden');
    authView.classList.remove('hidden');
    authTitle.textContent = state.initialized ? 'Enter 4-Digit PIN' : 'Create 4-Digit PIN';
    authSubtitle.textContent = state.initialized
      ? 'Enter your 4-digit PIN code to unlock saved logins.'
      : 'Choose a 4-digit PIN code to encrypt your logins locally with AES-256-GCM.';
    authSubmit.textContent = state.initialized ? 'Unlock' : 'Set 4-Digit PIN';
    return;
  }

  authView.classList.add('hidden');
  vaultView.classList.remove('hidden');
  lockBtn.classList.remove('hidden');
  autoSaveSelect.value = state.settings.autoSaveMode;
  autoLockSelect.value = String(state.settings.autoLockMinutes);
  genLength.value = String(state.settings.generator.length);
  refreshGenerator();
  renderEntries();
}

function renderEntries() {
  const q = (searchInput.value || '').trim().toLowerCase();
  const filtered = state.entries.filter(
    (e) =>
      e.domain.toLowerCase().includes(q) ||
      e.username.toLowerCase().includes(q) ||
      (e.siteName || '').toLowerCase().includes(q),
  );
  entriesList.innerHTML = '';
  if (filtered.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'subtitle';
    empty.textContent = 'No saved logins yet. Visit any signup form to auto-generate and save.';
    entriesList.appendChild(empty);
    return;
  }

  for (const entry of filtered) {
    const row = document.createElement('div');
    row.className = 'entry';

    const info = document.createElement('div');
    const domainEl = document.createElement('div');
    domainEl.className = 'entry-domain';
    domainEl.textContent = entry.domain;
    const userEl = document.createElement('div');
    userEl.className = 'entry-user';
    userEl.textContent = entry.username;
    info.append(domainEl, userEl);

    const actions = document.createElement('div');
    actions.className = 'entry-actions';

    const copyBtn = document.createElement('button');
    copyBtn.className = 'mini-btn';
    copyBtn.textContent = 'Copy';
    copyBtn.addEventListener('click', async () => {
      await navigator.clipboard.writeText(entry.password);
      copyBtn.textContent = 'Copied';
      setTimeout(() => (copyBtn.textContent = 'Copy'), 1500);
    });

    const delBtn = document.createElement('button');
    delBtn.className = 'mini-btn';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', async () => {
      const res = await chrome.runtime.sendMessage({ type: 'DELETE_CREDENTIAL', id: entry.id });
      if (res.ok) {
        state.entries = res.entries;
        renderEntries();
      }
    });

    actions.append(copyBtn, delBtn);
    row.append(info, actions);
    entriesList.appendChild(row);
  }
}

function refreshGenerator() {
  const len = Number(genLength.value) || 20;
  generatedPwd = generatePassword({ ...state.settings.generator, length: len });
  genPreview.textContent = generatedPwd;
  const info = estimateEntropy(generatedPwd);
  genEntropy.textContent = info.label + ' · ' + info.bits + ' bits';
  genLengthLabel.textContent = len + ' chars';
}

authForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.classList.add('hidden');
  const pin = pinInput.value.replace(/\\D/g, '').slice(0, 4);
  if (pin.length !== 4) {
    authError.textContent = 'Enter a 4-digit numeric PIN.';
    authError.classList.remove('hidden');
    return;
  }
  const type = state.initialized ? 'UNLOCK_VAULT' : 'SETUP_VAULT';
  const res = await chrome.runtime.sendMessage({ type, pin });
  if (!res.ok) {
    authError.textContent = res.error || 'Incorrect 4-digit PIN.';
    authError.classList.remove('hidden');
    return;
  }
  pinInput.value = '';
  state.initialized = true;
  state.unlocked = true;
  state.entries = res.entries;
  state.settings = res.settings;
  renderState();
});

lockBtn.addEventListener('click', async () => {
  await chrome.runtime.sendMessage({ type: 'LOCK_VAULT' });
  state.unlocked = false;
  state.entries = [];
  renderState();
});

searchInput.addEventListener('input', renderEntries);
genLength.addEventListener('input', refreshGenerator);
document.getElementById('gen-refresh').addEventListener('click', refreshGenerator);
document.getElementById('gen-copy').addEventListener('click', async () => {
  await navigator.clipboard.writeText(generatedPwd);
});

autoSaveSelect.addEventListener('change', async () => {
  const res = await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    settings: { autoSaveMode: autoSaveSelect.value },
  });
  if (res.ok) state.settings = res.settings;
});

autoLockSelect.addEventListener('change', async () => {
  const res = await chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    settings: { autoLockMinutes: Number(autoLockSelect.value) },
  });
  if (res.ok) state.settings = res.settings;
});

document.getElementById('export-btn').addEventListener('click', async () => {
  const res = await chrome.runtime.sendMessage({ type: 'EXPORT_VAULT' });
  if (res.ok && res.payload) {
    const blob = new Blob([JSON.stringify(res.payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'keysmith-encrypted-vault.json';
    a.click();
    URL.revokeObjectURL(url);
  }
});

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const target = btn.dataset.tab;
    ['vault', 'generator', 'settings'].forEach((t) => {
      document.getElementById('tab-' + t).classList.toggle('hidden', t !== target);
    });
  });
});

init();
`;

  const readmeTxt = `KEYSMITH PASSWORD VAULT — CHROME EXTENSION (MANIFEST V3)
========================================================

How to install in Google Chrome, Brave, Edge, or Arc:

1. Unzip this folder somewhere permanent on your computer (for example: Documents/keysmith-extension).
2. Open Chrome and navigate to: chrome://extensions
3. Turn on "Developer mode" (toggle in the top-right corner).
4. Click "Load unpacked" and select the unzipped keysmith-extension folder.
5. Pin "Keysmith Password Vault" to your Chrome toolbar, click it once to set your 4-digit PIN code, and start creating accounts online!

Security Architecture:
- Unlock Method: 4-digit numeric PIN code
- Encryption: AES-256-GCM authenticated encryption via Web Crypto API
- Key Derivation: PBKDF2-HMAC-SHA256 (${DEFAULT_PBKDF2_ITERATIONS.toLocaleString()} iterations) with unique 128-bit salt per save
- Randomness: Cryptographically secure rejection sampling (crypto.getRandomValues)
- Storage: 100% local in chrome.storage.local (zero external servers, zero telemetry)
`;

  return [
    {
      path: 'manifest.json',
      language: 'json',
      description: 'Manifest V3 extension permissions, popup action, service worker, and content script declaration.',
      content: manifestJson,
    },
    {
      path: 'crypto.js',
      language: 'javascript',
      description: 'Web Crypto API engine for PBKDF2-SHA256 key derivation, AES-256-GCM encryption, and unbiased CSPRNG generation.',
      content: cryptoJs,
    },
    {
      path: 'background.js',
      language: 'javascript',
      description: 'MV3 service worker managing encrypted vault storage, session unlock state, and auto-lock alarms.',
      content: backgroundJs,
    },
    {
      path: 'content.js',
      language: 'javascript',
      description: 'Shadow DOM content script detecting signup forms, injecting inline password generation, and auto-saving logins.',
      content: contentJs,
    },
    {
      path: 'popup.html',
      language: 'html',
      description: 'Toolbar popup markup for 4-digit PIN unlock, credential vault, password generator, and settings.',
      content: popupHtml,
    },
    {
      path: 'popup.css',
      language: 'css',
      description: 'Clean, compact toolbar popup stylesheet for Chrome extension window.',
      content: popupCss,
    },
    {
      path: 'popup.js',
      language: 'javascript',
      description: 'Popup UI controller handling unlock flows, clipboard copy, search, generator controls, and encrypted export.',
      content: popupJs,
    },
    {
      path: 'README.txt',
      language: 'text',
      description: 'Step-by-step Chrome Developer Mode installation guide and cryptographic overview.',
      content: readmeTxt,
    },
  ];
}
