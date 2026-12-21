// THREATIFY desktop window. Talks to the main process only through
// window.threatify (see app/preload/preload.js).
const api = window.threatify;
const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

const resultPanel = $("#result");
let currentView = "url";
let imageBytes = null;
let imageType = "";

// ---------- helpers ----------

function escapeHtml(value) {
  const element = document.createElement("div");
  element.textContent = value == null ? "" : String(value);
  return element.innerHTML.replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function toast(message) {
  const element = document.createElement("div");
  element.className = "toast";
  element.textContent = message;
  document.body.appendChild(element);
  setTimeout(() => element.remove(), 4000);
}

async function busy(button, task) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    return await task();
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

function riskClass(risk) {
  const value = String(risk || "clean").toLowerCase();
  return ["clean", "low", "medium", "high"].includes(value) ? value : "clean";
}

function formatDate(value) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

// ---------- navigation ----------

function showView(name) {
  currentView = name;
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  $$(".view").forEach((view) => { view.hidden = view.dataset.view !== name; });
  resultPanel.hidden = true;
  if (name === "history") loadHistory();
  if (name === "settings") loadSettings();
}

$$(".nav-item").forEach((item) => item.addEventListener("click", () => showView(item.dataset.view)));

// ---------- result rendering ----------

function aiLine(result) {
  const source = result.aiSource || "none";
  if (source === "none") {
    const why = result.fallbackReason ? ` (${escapeHtml(result.fallbackReason)})` : "";
    return `<span>AI: not used${why}</span>`;
  }
  const who = source === "gemini" ? "Gemini" : "model on this PC";
  const fallback = result.fallbackReason
    ? ` <span class="fallback">— Gemini unavailable: ${escapeHtml(result.fallbackReason)}</span>` : "";
  return `<span>AI (${who}): <strong>${escapeHtml(result.verdict)}</strong>, ${escapeHtml(result.confidence)}%${fallback}</span>`;
}

function loginTimeline(result) {
  if (!result.groups || !result.groups.length) return "";
  const rows = result.groups
    .slice()
    .sort((a, b) => b.failures - a.failures)
    .slice(0, 40)
    .map((group) => `<tr class="${group.burst ? "burst" : ""}">
        <td>${escapeHtml(group.user)}</td>
        <td>${escapeHtml(group.ip === "local" ? "this PC" : group.ip)}</td>
        <td class="num">${group.failures}</td>
        <td class="num">${group.successes}</td>
        <td>${escapeHtml(group.first)}</td>
        <td>${escapeHtml(group.last)}</td>
      </tr>`).join("");
  return `<table class="timeline">
      <thead><tr><th>User</th><th>From</th><th>Failed</th><th>Succeeded</th><th>First</th><th>Last</th></tr></thead>
      <tbody>${rows}</tbody></table>`;
}

function auditWarning(result) {
  if (result.audit === "off" || result.audit === "success-only") {
    return `<div class="audit-warning">Windows is not recording failed sign-ins, so wrong passwords can't be seen.
      To turn it on, run this in an administrator terminal:
      <code>auditpol /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /failure:enable</code></div>`;
  }
  return "";
}

function renderResult(result) {
  resultPanel.hidden = false;
  resultPanel.className = "result";
  if (!result || result.canceled) {
    resultPanel.hidden = true;
    return;
  }
  if (!result.succeeded) {
    resultPanel.innerHTML = `<p class="error">${escapeHtml(result.errorMessage || "The check failed.")}</p>`;
    return;
  }
  const risk = result.riskLevel || "Clean";
  resultPanel.classList.add(`risk-${riskClass(risk)}`);

  const indicators = (result.indicators || []).length
    ? `<ul class="indicators">${result.indicators.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : `<p class="hint">No rule was triggered.</p>`;
  const reasons = (result.reasons || []).length
    ? `<ul class="reasons">${result.reasons.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : "";
  const ruleLine = result.ruleScore != null
    ? `<span>Rules: ${escapeHtml(result.ruleRisk || risk)} (${result.ruleScore})</span>` : "";
  const ai = result.module === "login" || result.audit ? "" : aiLine(result);
  const emailLine = result.module === "email" && result.fromDomain
    ? `<span>From <strong>${escapeHtml(result.fromDomain)}</strong>${(result.attachments || []).length ? ` · attachments: ${escapeHtml(result.attachments.join(", "))}` : ""}</span>` : "";
  const extracted = result.extractedText
    ? `<details class="extracted"><summary>Text read from the image</summary><pre>${escapeHtml(result.extractedText)}</pre></details>` : "";
  const events = result.eventCount != null ? `<span>${result.eventCount} sign-in events checked</span>` : "";

  resultPanel.innerHTML = `
    <div class="result-head">
      <div>
        <span class="chip ${riskClass(risk)}">${escapeHtml(risk)}</span>
        ${result.title ? `<p class="result-title">${escapeHtml(result.title)}</p>` : ""}
        <p class="breakdown">${[ruleLine, ai, emailLine, events].filter(Boolean).join("")}</p>
        ${reasons}
      </div>
      <div class="score" aria-label="score">${escapeHtml(result.score)}</div>
    </div>
    ${auditWarning(result)}
    ${indicators}
    ${loginTimeline(result)}
    ${extracted}
    <p class="verdict-note">A warning to look at more closely, not proof. ${result.record ? "Saved to History." : ""}</p>`;
  resultPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

// ---------- text checks ----------

function bindTextForm(formSelector, inputSelector, moduleName) {
  const form = $(formSelector);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = $(inputSelector).value;
    if (!input.trim()) {
      $(inputSelector).focus();
      return;
    }
    const button = form.querySelector("button[type=submit]");
    const result = await busy(button, () => api.analyze(moduleName, input));
    renderResult(result);
    refreshHealth();
  });
}

bindTextForm("#urlForm", "#urlInput", "url");
bindTextForm("#messageForm", "#messageInput", "message");
bindTextForm("#emailForm", "#emailInput", "email");

$("#openEml").addEventListener("click", async () => {
  const file = await api.openEmailFile();
  if (file && !file.canceled && file.text != null) {
    $("#emailInput").value = file.text;
    toast(`Loaded ${file.name}`);
  } else if (file && file.errorMessage) {
    toast(file.errorMessage);
  }
});

// ---------- screenshot / QR ----------

const dropZone = $("#dropZone");

async function takeImage(file) {
  if (!file || !/^image\/(png|jpeg)$/.test(file.type)) {
    toast("Use a PNG or JPEG image.");
    return;
  }
  if (file.size > 15 * 1024 * 1024) {
    toast("Image is over 15 MB.");
    return;
  }
  imageBytes = new Uint8Array(await file.arrayBuffer());
  imageType = file.type;
  const preview = $("#imagePreview");
  if (preview.src) URL.revokeObjectURL(preview.src);
  preview.src = URL.createObjectURL(file);
  preview.hidden = false;
  $("#dropText").hidden = true;
  $("#imageCheck").disabled = false;
}

dropZone.addEventListener("click", () => $("#imageFile").click());
dropZone.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    $("#imageFile").click();
  }
});
$("#imageFile").addEventListener("change", (event) => takeImage(event.target.files[0]));
dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  dropZone.classList.add("over");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("over"));
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("over");
  takeImage(event.dataTransfer.files[0]);
});
document.addEventListener("paste", (event) => {
  if (currentView !== "image") return;
  const item = Array.from(event.clipboardData.items).find((entry) => entry.type.startsWith("image/"));
  if (item) takeImage(item.getAsFile());
});

$("#imageCheck").addEventListener("click", async (event) => {
  if (!imageBytes) return;
  const result = await busy(event.currentTarget, () => api.analyzeImage(imageBytes, imageType));
  renderResult(result);
});

// ---------- logins ----------

$("#scanLogins").addEventListener("click", async (event) => {
  const result = await busy(event.currentTarget, () => api.scanLogins());
  renderResult(result);
});

$("#importLogins").addEventListener("click", async (event) => {
  const result = await busy(event.currentTarget, () => api.importLogins());
  renderResult(result);
});

// ---------- history ----------

let searchTimer = null;

async function loadHistory() {
  const text = $("#historySearch").value.trim();
  const sort = $("#historySort").value;
  let records;
  if (text) records = await api.historySearch(text);
  else if (sort === "newest") records = await api.historyList();
  else records = await api.historySort(sort);
  renderHistory(Array.isArray(records) ? records : []);
  const cloud = await api.cloudStatus();
  $("#syncState").textContent = !cloud.configured
    ? "Cloud sync is not set up (no threatify.conf). History is kept on this PC."
    : !cloud.signedIn
      ? "Not signed in: history is kept on this PC only. Sign in under Settings."
      : `${cloud.sync.pending} waiting to upload${cloud.sync.at ? ` · last sync ${formatDate(cloud.sync.at)}` : ""}${cloud.sync.error ? ` · ${cloud.sync.error}` : ""}`;
}

function renderHistory(records) {
  const list = $("#historyList");
  if (!records.length) {
    list.innerHTML = `<li class="history-empty">No warnings yet.</li>`;
    return;
  }
  list.innerHTML = records.map((record) => `
    <li class="history-row" tabindex="0" data-id="${escapeHtml(record.clientId)}">
      <span class="chip ${riskClass(record.riskLevel)}">${escapeHtml(record.riskLevel)}</span>
      <span class="history-title">${escapeHtml(record.title)}</span>
      <span class="history-meta">${escapeHtml(record.module)} · ${escapeHtml(formatDate(record.detectedAt))}${record.synced ? " · synced" : ""}</span>
      <button class="history-delete" data-delete="${escapeHtml(record.clientId)}" aria-label="Delete">Delete</button>
    </li>`).join("");
  const byId = new Map(records.map((record) => [record.clientId, record]));
  list.querySelectorAll(".history-row").forEach((row) => {
    const open = () => {
      const record = byId.get(row.dataset.id);
      renderResult({
        succeeded: true,
        module: record.module,
        title: record.title,
        riskLevel: record.riskLevel,
        score: record.score,
        ruleScore: record.ruleScore,
        aiSource: record.aiSource,
        verdict: record.aiVerdict,
        confidence: record.aiConfidence,
        indicators: record.indicators,
        record: true,
      });
    };
    row.addEventListener("click", open);
    row.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
  });
  list.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async (event) => {
      event.stopPropagation();
      await api.historyDelete(button.dataset.delete);
      resultPanel.hidden = true;
      loadHistory();
    });
  });
}

$("#historySearch").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(loadHistory, 250);
});
$("#historySort").addEventListener("change", loadHistory);
$("#syncNow").addEventListener("click", async (event) => {
  await busy(event.currentTarget, () => api.cloudSync());
  loadHistory();
});

// ---------- settings ----------

async function loadSettings() {
  const value = await api.settingsGet();
  $$("input[name=aiMode]").forEach((input) => { input.checked = input.value === value.aiMode; });
  $("#geminiKeyState").textContent = value.hasGeminiKey ? "(saved)"
    : value.geminiKeySource === "environment" ? "(not saved here — using this PC's GEMINI_API_KEY variable)" : "(not set)";
  $("#urlhausKeyState").textContent = value.hasUrlhausKey ? "(saved)" : "(not set)";
  $("#clipboardWatcher").checked = Boolean(value.clipboardWatcher);
  $("#clipboardConsent").checked = Boolean(value.clipboardCloudConsent);
  $("#startWithWindows").checked = Boolean(value.startWithWindows);
  const hour = $("#feedHour");
  if (!hour.options.length) {
    for (let h = 0; h < 24; h += 1) hour.add(new Option(`${String(h).padStart(2, "0")}:00`, String(h)));
  }
  hour.value = String(value.feedHour);
  await showFeedState();
  await showAccount();
}

async function showFeedState() {
  const health = await api.health();
  const feeds = health.feeds || {};
  const loaded = feeds.loaded;
  const sources = Object.entries(feeds.sources || {}).map(([name, count]) => `${name} ${count}`).join(", ");
  $("#feedState").textContent = loaded
    ? `${loaded.urls} known-bad links loaded into a hash table of ${loaded.buckets} buckets (load factor ${Number(loaded.loadFactor).toFixed(2)}, longest chain ${loaded.longestChain}). ${sources ? `Sources: ${sources}.` : ""} ${feeds.updatedAt ? `Updated ${formatDate(feeds.updatedAt)}.` : ""}${feeds.error ? ` Last problem: ${feeds.error}` : ""}`
    : `No blocklist loaded yet.${feeds.error ? ` ${feeds.error}` : ""}`;
}

async function showAccount() {
  const cloud = await api.cloudStatus();
  $("#accountSignedIn").hidden = !cloud.signedIn;
  $("#accountSignedOut").hidden = cloud.signedIn;
  $("#accountName").textContent = cloud.email || "";
  if (!cloud.configured) {
    $("#cloudNote").textContent = "Cloud sync is not set up: copy threatify.conf.example to threatify.conf and add your Supabase URL and publishable key, then restart.";
    $$("#signInForm input, #signInForm button").forEach((element) => { element.disabled = true; });
  }
}

$$("input[name=aiMode]").forEach((input) => input.addEventListener("change", async () => {
  await api.settingsSet({ aiMode: input.value });
  refreshHealth();
}));

async function saveSecret(name, inputSelector) {
  const value = $(inputSelector).value.trim();
  const reply = await api.secretSet(name, value);
  $(inputSelector).value = "";
  toast(reply.succeeded === false ? reply.errorMessage : value ? "Key saved (encrypted)." : "Key removed.");
  loadSettings();
  refreshHealth();
}

$("#saveGeminiKey").addEventListener("click", () => saveSecret("geminiKey", "#geminiKey"));
$("#saveUrlhausKey").addEventListener("click", () => saveSecret("urlhausKey", "#urlhausKey"));
$("#feedHour").addEventListener("change", (event) => api.settingsSet({ feedHour: Number(event.target.value) }));
$("#updateFeeds").addEventListener("click", async (event) => {
  await busy(event.currentTarget, () => api.feedsUpdate());
  showFeedState();
  refreshHealth();
});
$("#clipboardWatcher").addEventListener("change", async (event) => {
  await api.settingsSet({ clipboardWatcher: event.target.checked });
  refreshHealth();
});
$("#clipboardConsent").addEventListener("change", (event) => api.settingsSet({ clipboardCloudConsent: event.target.checked }));
$("#startWithWindows").addEventListener("change", (event) => api.settingsSet({ startWithWindows: event.target.checked }));

$("#signInForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.target.querySelector("button[type=submit]");
  const reply = await busy(button, () => api.cloudSignIn($("#accountEmail").value, $("#accountPassword").value));
  $("#accountPassword").value = "";
  toast(reply.succeeded === false ? reply.errorMessage : "Signed in. Your history is syncing.");
  showAccount();
  refreshHealth();
});

$("#signUp").addEventListener("click", async (event) => {
  const reply = await busy(event.currentTarget, () => api.cloudSignUp($("#accountEmail").value, $("#accountPassword").value));
  $("#accountPassword").value = "";
  if (reply.succeeded === false) toast(reply.errorMessage);
  else if (reply.confirmEmail) toast("Account created. Open the confirmation email, then sign in.");
  else toast("Account created and signed in.");
  showAccount();
  refreshHealth();
});

$("#signOut").addEventListener("click", async () => {
  await api.cloudSignOut();
  showAccount();
  refreshHealth();
});

// ---------- status ----------

async function refreshHealth() {
  const health = await api.health();
  if (!health || health.succeeded === false) return;
  const mode = { auto: "Gemini first", local: "this PC only", off: "off" }[health.ai.mode] || health.ai.mode;
  $("#healthAi").textContent = `${mode} · Gemini ${health.ai.gemini} · local ${health.local}`;
  $("#healthFeeds").textContent = health.feeds.loaded ? `${health.feeds.loaded.urls} links` : "not loaded";
  $("#healthCloud").textContent = !health.cloud.configured ? "not set up"
    : health.cloud.signedIn ? `${health.cloud.email}${health.sync.pending ? ` · ${health.sync.pending} to upload` : ""}` : "signed out";
  $("#healthClipboard").textContent = health.clipboard ? "watching" : "off";
}

api.onOpenReport((result) => {
  const view = result.module === "image" ? "image" : result.module;
  showView(["url", "message", "email", "image"].includes(view) ? view : "history");
  renderResult(result);
});

refreshHealth();
setInterval(refreshHealth, 15000);
