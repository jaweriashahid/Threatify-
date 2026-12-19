// Settings in the app's data folder. Secrets (Gemini key, URLhaus key,
// Supabase session) are encrypted with Electron safeStorage (Windows DPAPI),
// so they are tied to this Windows user and never stored as plain text.
const fs = require("fs");
const path = require("path");
const { app, safeStorage } = require("electron");

const DEFAULTS = {
  aiMode: "auto",                 // auto | local | off
  clipboardWatcher: false,
  clipboardCloudConsent: false,   // may copied text go to Gemini?
  startWithWindows: false,
  feedHour: 9,                    // daily feed refresh time (local hour)
  lastFeedUpdate: null,
};

let cache = null;

function dataDir() {
  return app.getPath("userData");
}

function settingsPath() {
  return path.join(dataDir(), "settings.json");
}

function secretsPath() {
  return path.join(dataDir(), "secrets.bin");
}

function load() {
  if (cache) return cache;
  try {
    cache = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(settingsPath(), "utf8")) };
  } catch {
    cache = { ...DEFAULTS };
  }
  return cache;
}

function get(key) {
  return load()[key];
}

function set(changes) {
  cache = { ...load(), ...changes };
  fs.mkdirSync(dataDir(), { recursive: true });
  fs.writeFileSync(settingsPath(), JSON.stringify(cache, null, 2));
  return cache;
}

function readSecrets() {
  try {
    if (!safeStorage.isEncryptionAvailable()) return {};
    const decrypted = safeStorage.decryptString(fs.readFileSync(secretsPath()));
    return JSON.parse(decrypted);
  } catch {
    return {};
  }
}

function getSecret(name) {
  return readSecrets()[name] || "";
}

function setSecret(name, value) {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error("Windows encryption is not available; secret not saved");
  }
  const secrets = readSecrets();
  if (value) secrets[name] = value;
  else delete secrets[name];
  fs.mkdirSync(dataDir(), { recursive: true });
  fs.writeFileSync(secretsPath(), safeStorage.encryptString(JSON.stringify(secrets)));
}

module.exports = { dataDir, get, getSecret, load, set, setSecret };
