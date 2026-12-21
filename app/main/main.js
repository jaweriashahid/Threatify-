// THREATIFY desktop app: Electron main process.
const fs = require("fs");
const path = require("path");
const {
  app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, powerMonitor, Tray,
} = require("electron");

// a separate data folder (used by tests and UI snapshots)
if (process.env.THREATIFY_USER_DATA) app.setPath("userData", process.env.THREATIFY_USER_DATA);

const resourceRoot = app.isPackaged ? process.resourcesPath : path.resolve(__dirname, "..", "..");
const modelsDir = path.join(resourceRoot, "models");
// must be set before ai/classifier.js is loaded
process.env.THREATIFY_MODELS_DIR = modelsDir;

const settings = require("./settings");
const { Engine } = require("./engine");
const cloud = require("./cloud");
const store = require("./store");
const feeds = require("./feeds");
const domainAge = require("./domainage");
const checks = require("./checks");
const image = require("./image");
const eventlog = require("./eventlog");
const clipboardWatcher = require("./clipboard");
const { keySource, setKeyProvider } = require("../../ai/gemini");
const { aiHealth, setModeProvider } = require("../../ai");
const { localClassifierStatus, startLocalClassifier } = require("../../ai/classifier");

app.setAppUserModelId("pk.threatify.desktop");
if (!app.requestSingleInstanceLock()) app.quit();

let mainWindow = null;
let tray = null;
let quitting = false;
let engine = null;
const startHidden = process.argv.includes("--hidden");

function assetPath(name) {
  return path.join(__dirname, "..", "assets", name);
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1220,
    height: 820,
    minWidth: 900,
    minHeight: 620,
    show: false,
    backgroundColor: "#e6e2d8",
    title: "THREATIFY",
    icon: assetPath("icon.png"),
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "..", "preload", "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  mainWindow.setMenu(null);
  mainWindow.loadFile(path.join(__dirname, "..", "renderer", "index.html"));
  mainWindow.once("ready-to-show", () => {
    if (!startHidden) mainWindow.show();
    if (process.env.THREATIFY_UI_SNAPSHOT) {
      require("./snapshot").run(mainWindow, process.env.THREATIFY_UI_SNAPSHOT, app);
    }
  });
  // the window only ever shows the app's own page
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  mainWindow.webContents.on("will-navigate", (event) => event.preventDefault());
  mainWindow.on("close", (event) => {
    if (!quitting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });
}

function showWindow() {
  if (!mainWindow) createWindow();
  mainWindow.show();
  mainWindow.focus();
}

function openReport(result) {
  showWindow();
  mainWindow.webContents.send("open-report", result);
}

function buildTray() {
  tray = new Tray(nativeImage.createFromPath(assetPath("tray.png")));
  tray.setToolTip("THREATIFY");
  const refresh = () => {
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: "Open THREATIFY", click: showWindow },
      {
        label: clipboardWatcher.running() ? "Pause clipboard watcher" : "Start clipboard watcher",
        click: () => {
          setClipboardWatcher(!clipboardWatcher.running());
          refresh();
        },
      },
      { type: "separator" },
      { label: "Quit", click: () => { quitting = true; app.quit(); } },
    ]));
  };
  refresh();
  tray.on("click", showWindow);
  return refresh;
}

let refreshTray = () => {};

function setClipboardWatcher(on) {
  settings.set({ clipboardWatcher: on });
  if (on) clipboardWatcher.start(openReport);
  else clipboardWatcher.stop();
  refreshTray();
}

// ---- feeds: once a day after the chosen hour, and at first start ----
async function updateFeeds(force = false) {
  const last = settings.get("lastFeedUpdate");
  const now = new Date();
  const due = force || !feeds.hasFeeds(settings.dataDir()) || !last ||
    (new Date(last).toDateString() !== now.toDateString() && now.getHours() >= settings.get("feedHour"));
  if (!due) return feeds.status();
  const state = await feeds.update({
    dataDir: settings.dataDir(),
    engine,
    urlhausKey: settings.getSecret("urlhausKey"),
  });
  settings.set({ lastFeedUpdate: state.updatedAt, feedState: { sources: state.sources, error: state.error } });
  return state;
}

function health() {
  return {
    ai: aiHealth(),
    local: localClassifierStatus(),
    feeds: feeds.status(),
    cloud: cloud.status(),
    sync: store.syncStatus(),
    clipboard: clipboardWatcher.running(),
  };
}

// ---- IPC: every function the window may call ----
function handle(channel, fn) {
  ipcMain.handle(channel, async (event, ...args) => {
    if (event.senderFrame && !event.senderFrame.url.startsWith("file://")) {
      throw new Error("blocked");
    }
    try {
      return await fn(...args);
    } catch (error) {
      return { succeeded: false, errorMessage: error.message };
    }
  });
}

function registerIpc() {
  handle("health", async () => health());

  handle("analyze", async (moduleName, input) => {
    if (!["url", "message", "email"].includes(moduleName)) throw new Error("unknown check");
    return checks.analyzeText(moduleName, String(input).slice(0, 2 * 1024 * 1024));
  });

  handle("analyze-image", async (bytes, mimeType) => {
    if (!(bytes instanceof Uint8Array) || bytes.length > 15 * 1024 * 1024) {
      throw new Error("Image must be under 15 MB");
    }
    return image.analyzeImage(bytes, mimeType);
  });

  handle("open-email-file", async () => {
    const choice = await dialog.showOpenDialog(mainWindow, {
      title: "Open an email",
      filters: [{ name: "Email", extensions: ["eml", "txt"] }],
      properties: ["openFile"],
    });
    if (choice.canceled || !choice.filePaths[0]) return { canceled: true };
    const file = choice.filePaths[0];
    if (fs.statSync(file).size > 10 * 1024 * 1024) throw new Error("Email file is over 10 MB");
    return { canceled: false, name: path.basename(file), text: fs.readFileSync(file, "latin1") };
  });

  const saveLoginReport = (result) => {
    if (result.succeeded && result.score > 0) {
      result.record = store.add({
        module: "login",
        source: result.source,
        title: `Windows logons: ${result.eventCount} events`,
        ruleScore: result.score,
        aiSource: "none",
        aiVerdict: "",
        aiConfidence: 0,
        score: result.score,
        riskLevel: result.riskLevel,
        indicators: result.indicators,
      });
    }
    return result;
  };

  handle("scan-logins", async () => saveLoginReport(await eventlog.scanLive()));

  handle("import-logins", async () => {
    const choice = await dialog.showOpenDialog(mainWindow, {
      title: "Open a Windows log export",
      filters: [{ name: "Windows logs", extensions: ["evtx", "xml"] }],
      properties: ["openFile"],
    });
    if (choice.canceled || !choice.filePaths[0]) return { canceled: true };
    return saveLoginReport(await eventlog.importFile(choice.filePaths[0]));
  });

  handle("history-list", async () => store.list());
  handle("history-search", async (text) => store.search(String(text || "")));
  handle("history-sort", async (key) => store.sort(key));
  handle("history-delete", async (clientId) => store.remove(String(clientId)));

  handle("settings-get", async () => ({
    ...settings.load(),
    hasGeminiKey: Boolean(settings.getSecret("geminiKey")),
    geminiKeySource: keySource(),
    hasUrlhausKey: Boolean(settings.getSecret("urlhausKey")),
  }));

  handle("settings-set", async (changes) => {
    const allowed = {};
    if (["auto", "local", "off"].includes(changes.aiMode)) allowed.aiMode = changes.aiMode;
    if (typeof changes.clipboardCloudConsent === "boolean") allowed.clipboardCloudConsent = changes.clipboardCloudConsent;
    if (Number.isInteger(changes.feedHour) && changes.feedHour >= 0 && changes.feedHour <= 23) allowed.feedHour = changes.feedHour;
    if (typeof changes.startWithWindows === "boolean") {
      allowed.startWithWindows = changes.startWithWindows;
      if (app.isPackaged) {
        app.setLoginItemSettings({ openAtLogin: changes.startWithWindows, args: ["--hidden"] });
      }
    }
    settings.set(allowed);
    if (typeof changes.clipboardWatcher === "boolean") setClipboardWatcher(changes.clipboardWatcher);
    return settings.load();
  });

  handle("secret-set", async (name, value) => {
    if (!["geminiKey", "urlhausKey"].includes(name)) throw new Error("unknown setting");
    settings.setSecret(name, String(value || "").trim());
    return { succeeded: true };
  });

  handle("feeds-update", async () => updateFeeds(true));

  handle("cloud-status", async () => ({ ...cloud.status(), sync: store.syncStatus() }));
  handle("cloud-sign-in", async (email, password) => {
    await store.idle();       // never switch accounts in the middle of a sync
    const result = await cloud.signIn(String(email), String(password));
    await store.sync();
    return result;
  });
  handle("cloud-sign-up", async (email, password) => cloud.signUp(String(email), String(password)));
  handle("cloud-sign-out", async () => {
    await store.idle();
    return cloud.signOut();
  });
  handle("cloud-sync", async () => store.sync());

  handle("clipboard-ignore", async () => clipboardWatcher.ignoreFor(3000));
}

app.on("second-instance", showWindow);

app.whenReady().then(async () => {
  const dataDir = settings.dataDir();
  fs.mkdirSync(dataDir, { recursive: true });

  setKeyProvider(() => settings.getSecret("geminiKey"));
  setModeProvider(() => settings.get("aiMode"));

  engine = new Engine(path.join(resourceRoot, "threatify.exe"), dataDir);
  engine.start();
  engine.onRestart = () => feeds.reload({ dataDir, engine }).catch(() => {});

  await cloud.init(resourceRoot).catch((error) => console.error("[cloud]", error.message));
  store.init(dataDir, engine, cloud);
  // copied text stays on this PC unless the user allowed cloud use
  store.setLocalOnlyRule((record) => record.source === "clipboard" && !settings.get("clipboardCloudConsent"));
  domainAge.init(dataDir, cloud);
  checks.init(engine, store);
  image.init(engine, modelsDir, dataDir);
  eventlog.init(engine, dataDir);
  feeds.restore(settings.get("feedState"));

  registerIpc();
  createWindow();
  refreshTray = buildTray();
  startLocalClassifier();

  if (feeds.hasFeeds(dataDir)) await feeds.reload({ dataDir, engine }).catch(() => {});
  updateFeeds().catch((error) => console.error("[feeds]", error.message));
  setInterval(() => updateFeeds().catch(() => {}), 60 * 60 * 1000);

  if (settings.get("clipboardWatcher")) clipboardWatcher.start(openReport);

  // retry the Supabase queue every minute and when the PC wakes up
  setInterval(() => store.sync().catch(() => {}), 60 * 1000);
  powerMonitor.on("resume", () => store.sync().catch(() => {}));
  store.sync().catch(() => {});
});

app.on("before-quit", () => {
  quitting = true;
});

app.on("will-quit", () => {
  clipboardWatcher.stop();
  if (engine) engine.stop();
  image.shutdown();
});

// keep running in the tray when the window is closed
app.on("window-all-closed", () => {});
