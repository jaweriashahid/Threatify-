// End-to-end check of the desktop main-process modules, run inside
// Electron (no window shown): npm run smoke
const fs = require("fs");
const os = require("os");
const path = require("path");
const { app, BrowserWindow } = require("electron");

const root = path.resolve(__dirname, "..");
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "threatify-smoke-"));
app.setPath("userData", dataDir);
process.env.THREATIFY_MODELS_DIR = path.join(root, "models");

// Electron on Windows may not show console output in every terminal,
// so the report is also written to a file.
const logFile = process.env.THREATIFY_SMOKE_LOG || path.join(os.tmpdir(), "threatify-smoke.log");
const lines = [];
fs.writeFileSync(logFile, "");
function log(text) {
  lines.push(text);
  fs.appendFileSync(logFile, text + "\n");
  console.log(text);
}
process.on("unhandledRejection", (error) => log(`FAIL: unhandled ${error && error.stack}`));
process.on("uncaughtException", (error) => log(`FAIL: uncaught ${error && error.stack}`));

let passed = 0;
let failed = 0;
function check(condition, message, detail) {
  if (condition) passed += 1;
  else {
    failed += 1;
    log(`FAIL: ${message} ${detail !== undefined ? JSON.stringify(detail).slice(0, 600) : ""}`);
  }
}

async function screenshotOf(html) {
  const win = new BrowserWindow({ show: false, width: 700, height: 300, webPreferences: { offscreen: true } });
  await win.loadURL("data:text/html;charset=utf-8," + encodeURIComponent(html));
  await new Promise((resolve) => setTimeout(resolve, 400));
  const image = await win.webContents.capturePage();
  win.destroy();
  return image.toPNG();
}

// keep running after the offscreen screenshot window closes
app.on("window-all-closed", () => {});

app.whenReady().then(async () => {
  const { Engine } = require("../app/main/engine");
  const cloud = require("../app/main/cloud");
  const store = require("../app/main/store");
  const feeds = require("../app/main/feeds");
  const domainAge = require("../app/main/domainage");
  const checks = require("../app/main/checks");
  const image = require("../app/main/image");
  const eventlog = require("../app/main/eventlog");
  const clipboard = require("../app/main/clipboard");
  const { setModeProvider } = require("../ai");

  setModeProvider(() => "local");
  const engine = new Engine(path.join(root, "threatify.exe"), dataDir);
  engine.start();
  await cloud.init(path.join(dataDir, "no-config"));
  store.init(dataDir, engine, cloud);
  domainAge.init(dataDir, cloud);
  checks.init(engine, store);
  image.init(engine, path.join(root, "models"), dataDir);
  eventlog.init(engine, dataDir);

  try {
    // engine + protocol escaping
    const pong = await engine.request("ping");
    check(pong.pong === true, "engine answers ping");
    const multi = await engine.request("analyze-message", "line one\nline\ttwo \\ back");
    check(multi.succeeded, "multi-line argument survives escaping", multi);

    // blocklist through the hash table
    fs.mkdirSync(path.join(dataDir, "feeds"), { recursive: true });
    fs.writeFileSync(path.join(dataDir, "feeds", "test.txt"), "http://smoke-phish.example/login\nhttps://other.example/x\n");
    const loaded = await feeds.reload({ dataDir, engine });
    check(loaded.loaded && loaded.loaded.urls === 2, "blocklist loads feed folder", loaded);
    const listed = await checks.analyzeText("url", "https://smoke-phish.example/login/", { save: false });
    check(listed.ruleScore >= 8 && listed.indicators.some((i) => i.includes("blocklist")), "listed URL is High from the hash table", listed);
    check(["local", "none"].includes(listed.aiSource), "AI opinion source is local or none", listed.aiSource);
    check(feeds.urlsFromUrlhausCsv('# c\n"1","2026-12-01","http://a.example/x","online"\n')[0] === "http://a.example/x", "URLhaus CSV parsing");

    // domain helpers
    check(domainAge.registeredDomain("login.secure.example.com.pk") === "example.com.pk", "registered domain for .com.pk");
    check(domainAge.registeredDomain(domainAge.hostOf("https://user@Login.PayPal.com:443/x")) === "paypal.com", "host parsing");

    // URL / message / email
    const look = await checks.analyzeText("url", "http://paypa1.com/login");
    check(look.indicators.includes("lookalike of paypal.com") && look.record, "lookalike URL saved as report", look);
    const msg = await checks.analyzeText("message", "Urgent action required: verify your account at http://fiverr-orders-payment.pro");
    check(msg.riskLevel === "High", "scam message is High", msg);
    const emailText = fs.readFileSync(path.join(root, "tests", "data", "emails", "phish_fiverr_payment.eml"), "latin1");
    const email = await checks.analyzeText("email", emailText);
    check(email.riskLevel === "High" && email.fromDomain === "fiverr-orders-payment.pro", "Fiverr scam email is High", email);
    check(email.indicators.some((i) => i.includes("Reply-To")) && email.indicators.some((i) => i.includes("link text")),
      "email shows Reply-To and link-text findings", email.indicators);
    const safe = await checks.analyzeText("email", fs.readFileSync(path.join(root, "tests", "data", "emails", "safe_personal.eml"), "latin1"));
    check(safe.ruleScore === 0, "personal email has no rule points", safe);

    log("step: QR");
    // QR code -> URL check
    const QRCode = require("qrcode");
    const qrPng = await QRCode.toBuffer("http://smoke-phish.example/login", { width: 320 });
    const qr = await image.analyzeImage(qrPng, "image/png", { mode: "local" });
    check(qr.qrText === "http://smoke-phish.example/login", "QR code decoded", qr.qrText);
    check(qr.ruleScore >= 8 && qr.riskLevel === "High", "QR to listed link is High", qr);

    log("step: OCR");
    // screenshot -> tesseract.js OCR -> message rules
    const shot = await screenshotOf(`<body style="font:28px Arial;padding:20px;background:#fff">
      URGENT: your account suspended.<br>Verify your account now at<br>http://paypa1.com/login</body>`);
    const ocr = await image.analyzeImage(shot, "image/png", { mode: "local" });
    check(/account suspended/i.test(ocr.extractedText), "OCR reads the screenshot text", ocr.extractedText);
    check(ocr.indicators.some((i) => i.includes("paypal.com")) && ["Medium", "High"].includes(ocr.riskLevel),
      "screenshot scam is flagged", ocr);

    log("step: event log");
    // Windows event log (sample export, no admin needed)
    const logins = await eventlog.importFile(path.join(root, "tests", "data", "security_sample.xml"));
    check(logins.riskLevel === "High" && logins.groups.length >= 3, "event log sample is High with groups", logins);
    check(eventlog.auditStatus("  Logon                  Success and Failure") === "success-and-failure", "audit status parsing");

    // history: C++ linked list search and bubble sort
    const all = store.list();
    check(all.length >= 4, "reports stored", all.length);
    const found = await store.search("fiverr");
    check(found.length >= 2 && found.every((r) => JSON.stringify(r).toLowerCase().includes("fiverr")), "C++ search finds fiverr reports", found.map((r) => r.title));
    const sorted = await store.sort("risk");
    const rank = { High: 3, Medium: 2, Low: 1, Clean: 0 };
    check(sorted.every((r, i) => i === 0 || rank[sorted[i - 1].riskLevel] >= rank[r.riskLevel]), "C++ bubble sort by risk", sorted.map((r) => r.riskLevel));
    const removeId = all[all.length - 1].clientId;
    await store.remove(removeId);
    check(!store.find(removeId), "report delete");
    check(store.syncStatus().pending === store.list().length, "unsynced reports wait for sign-in");

    // clipboard filter
    check(clipboard.worthChecking("paypa1.com") === "url", "clipboard: bare domain is a URL");
    check(clipboard.worthChecking("ok") === "", "clipboard: short text ignored");
  } catch (error) {
    failed += 1;
    log(`FAIL: smoke test crashed: ${error.stack}`);
  }

  log(`\nDesktop smoke: ${passed} passed, ${failed} failed`);
  console.log(`(report also in ${logFile})`);
  engine.stop();
  await image.shutdown();
  setTimeout(() => {
    try {
      fs.rmSync(dataDir, { recursive: true, force: true });
    } catch {
      // the engine process may still hold the folder for a moment
    }
    app.exit(failed ? 1 : 0);
  }, 500);
});
