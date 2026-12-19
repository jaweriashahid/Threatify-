// The only bridge between the page and the main process: a fixed list of
// functions, no Node access in the page.
const { contextBridge, ipcRenderer } = require("electron");

const call = (channel) => (...args) => ipcRenderer.invoke(channel, ...args);

contextBridge.exposeInMainWorld("threatify", {
  health: call("health"),
  analyze: call("analyze"),
  analyzeImage: call("analyze-image"),
  openEmailFile: call("open-email-file"),
  scanLogins: call("scan-logins"),
  importLogins: call("import-logins"),
  historyList: call("history-list"),
  historySearch: call("history-search"),
  historySort: call("history-sort"),
  historyDelete: call("history-delete"),
  settingsGet: call("settings-get"),
  settingsSet: call("settings-set"),
  secretSet: call("secret-set"),
  feedsUpdate: call("feeds-update"),
  cloudStatus: call("cloud-status"),
  cloudSignIn: call("cloud-sign-in"),
  cloudSignUp: call("cloud-sign-up"),
  cloudSignOut: call("cloud-sign-out"),
  cloudSync: call("cloud-sync"),
  clipboardIgnore: call("clipboard-ignore"),
  onOpenReport: (callback) => ipcRenderer.on("open-report", (_event, result) => callback(result)),
});
