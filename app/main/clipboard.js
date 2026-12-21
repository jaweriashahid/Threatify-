// Background check of copied links, text and images. Only Medium or
// High results raise a Windows notification (at most one per 10 seconds).
const crypto = require("crypto");
const { clipboard, Notification } = require("electron");
const settings = require("./settings");
const checks = require("./checks");
const image = require("./image");

const INTERVAL_MS = 1500;
const NOTIFY_GAP_MS = 10000;

let timer = null;
let lastHash = "";
let lastNotified = 0;
let busy = false;
let ignoreUntil = 0;
let onOpen = null;

function hash(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function worthChecking(text) {
  const value = text.trim();
  if (/(https?:\/\/|www\.)\S+/i.test(value)) return "message";
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(value)) return "url";
  if (value.length >= 40 && value.length <= 5000 && /[a-z]{3}/i.test(value)) return "message";
  return "";
}

function notify(result) {
  if (!["Medium", "High"].includes(result.riskLevel)) return;
  if (Date.now() - lastNotified < NOTIFY_GAP_MS) return;
  lastNotified = Date.now();
  const first = (result.indicators[0] || result.reasons?.[0] || "").slice(0, 90);
  const note = new Notification({
    title: `THREATIFY: copied ${result.module === "image" ? "image" : "text"} looks ${result.riskLevel === "High" ? "dangerous" : "suspicious"}`,
    body: `${result.title.slice(0, 80)}\n${first}`,
  });
  note.on("click", () => onOpen && onOpen(result));
  note.show();
}

async function tick() {
  if (busy || Date.now() < ignoreUntil) return;
  busy = true;
  try {
    // copied text only goes to Gemini if the user agreed to that
    const mode = settings.get("clipboardCloudConsent") ? undefined : "local";
    const text = clipboard.readText();
    if (text) {
      const digest = hash("t" + text);
      if (digest === lastHash) return;
      lastHash = digest;
      const moduleName = worthChecking(text);
      if (!moduleName) return;
      const input = moduleName === "url" ? text.trim() : text;
      const result = await checks.analyzeText(moduleName, input, { source: "clipboard", mode, private: mode === "local" });
      if (result.succeeded) notify(result);
      return;
    }
    const picture = clipboard.readImage();
    if (!picture.isEmpty()) {
      const png = picture.toPNG();
      const digest = hash(png);
      if (digest === lastHash) return;
      lastHash = digest;
      const result = await image.analyzeImage(png, "image/png", { source: "clipboard", mode: mode || undefined, private: mode === "local" });
      if (result.succeeded) notify(result);
    }
  } catch (error) {
    console.error("[clipboard]", error.message);
  } finally {
    busy = false;
  }
}

// Text the app itself puts on the clipboard is not checked.
function ignoreFor(ms) {
  ignoreUntil = Date.now() + ms;
  lastHash = hash("t" + clipboard.readText());
}

function start(openHandler) {
  onOpen = openHandler;
  if (timer) return;
  // do not alert on whatever was already copied before the watcher started
  lastHash = hash("t" + clipboard.readText());
  timer = setInterval(tick, INTERVAL_MS);
}

function stop() {
  if (timer) clearInterval(timer);
  timer = null;
}

function running() {
  return Boolean(timer);
}

module.exports = { ignoreFor, running, start, stop, worthChecking };
