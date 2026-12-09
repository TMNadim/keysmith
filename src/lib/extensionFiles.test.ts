import test from 'node:test';
import assert from 'node:assert/strict';
import { buildExtensionFiles } from './extensionFiles';
import { DEFAULT_SETTINGS } from './storage';

test('buildExtensionFiles outputs valid Manifest V3 manifest.json and all required source files', () => {
  const files = buildExtensionFiles(DEFAULT_SETTINGS);
  const paths = files.map((f) => f.path);

  assert.deepEqual(paths, [
    'manifest.json',
    'crypto.js',
    'background.js',
    'content.js',
    'popup.html',
    'popup.css',
    'popup.js',
    'README.txt',
  ]);

  const manifestFile = files.find((f) => f.path === 'manifest.json');
  assert.ok(manifestFile);
  const manifest = JSON.parse(manifestFile.content);
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.background.service_worker, 'background.js');
  assert.equal(manifest.action.default_popup, 'popup.html');
  assert.ok(manifest.permissions.includes('storage'));
  assert.ok(manifest.content_scripts[0].js.includes('content.js'));
});

test('buildExtensionFiles injects configured user settings into crypto.js', () => {
  const customFiles = buildExtensionFiles({
    ...DEFAULT_SETTINGS,
    autoSaveMode: 'automatic',
    autoLockMinutes: 5,
    generator: {
      ...DEFAULT_SETTINGS.generator,
      length: 28,
    },
  });

  const cryptoFile = customFiles.find((f) => f.path === 'crypto.js');
  assert.ok(cryptoFile);
  assert.match(cryptoFile.content, /"length": 28/);
  assert.match(cryptoFile.content, /"autoSaveMode": "automatic"/);
  assert.match(cryptoFile.content, /"autoLockMinutes": 5/);

  const popupHtml = customFiles.find((f) => f.path === 'popup.html');
  const backgroundJs = customFiles.find((f) => f.path === 'background.js');
  assert.ok(popupHtml && backgroundJs);
  assert.match(popupHtml.content, /4-Digit PIN/);
  assert.match(popupHtml.content, /maxlength="4"/);
  assert.doesNotMatch(popupHtml.content, /Master Password/i);
  assert.match(backgroundJs.content, /isValidPin/);
});
