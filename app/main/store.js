// Local copy of every report, so the app works offline. Records not yet
// in Supabase are marked synced:false and pushed in batches. History
// search and sort run in the C++ engine (linked list, linear search,
// bubble sort) on a file written in ReportManager's format.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

let file = null;
let historyFile = null;
let data = { nextId: 1, records: [], pendingDeletes: [] };
let engine = null;
let cloud = null;
let syncing = false;
let lastSync = { at: null, error: "" };

function init(dataDir, engineRef, cloudRef) {
  file = path.join(dataDir, "reports.json");
  historyFile = path.join(dataDir, "history.txt");
  engine = engineRef;
  cloud = cloudRef;
  try {
    data = { ...data, ...JSON.parse(fs.readFileSync(file, "utf8")) };
  } catch {
    // first run
  }
}

function save() {
  fs.writeFileSync(file + ".tmp", JSON.stringify(data));
  fs.renameSync(file + ".tmp", file);
}

function add(fields) {
  const record = {
    localId: data.nextId++,
    clientId: crypto.randomUUID(),
    detectedAt: new Date().toISOString(),
    synced: false,
    ...fields,
    title: String(fields.title || "").slice(0, 300),
    indicators: (fields.indicators || []).slice(0, 20),
  };
  data.records.unshift(record);
  save();
  sync().catch(() => {});
  return record;
}

function list() {
  return data.records;
}

function find(clientId) {
  return data.records.find((record) => record.clientId === clientId);
}

async function remove(clientId) {
  const record = find(clientId);
  if (!record) return false;
  data.records = data.records.filter((item) => item.clientId !== clientId);
  if (record.synced) data.pendingDeletes.push(clientId);
  save();
  sync().catch(() => {});
  return true;
}

// ---- C++ search / sort ----

function escapeField(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\p")
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r");
}

// id|category|description|count|indicators...|score|risk|date|synced
function writeHistoryFile() {
  const lines = data.records.map((record) => {
    const indicators = record.indicators.slice(0, 10);
    return [
      record.localId,
      escapeField(record.module),
      escapeField(record.title),
      indicators.length,
      ...indicators.map(escapeField),
      record.score,
      escapeField(record.riskLevel),
      escapeField(record.detectedAt),
      record.synced ? 1 : 0,
    ].join("|");
  });
  fs.writeFileSync(historyFile, lines.join("\n") + (lines.length ? "\n" : ""));
}

function byLocalIds(ids) {
  const map = new Map(data.records.map((record) => [record.localId, record]));
  return ids.map((id) => map.get(id)).filter(Boolean);
}

async function search(text) {
  writeHistoryFile();
  await engine.request("reports-load", historyFile);
  const reply = await engine.request("reports-search", text);
  return byLocalIds(reply.ids || []);
}

async function sort(key) {
  writeHistoryFile();
  await engine.request("reports-load", historyFile);
  const reply = await engine.request("reports-sort", key === "risk" ? "risk" : "id");
  return byLocalIds(reply.ids || []);
}

// ---- Supabase sync ----

async function sync() {
  if (syncing || !cloud.isSignedIn()) return syncStatus();
  syncing = true;
  try {
    if (data.pendingDeletes.length) {
      await cloud.remove(data.pendingDeletes);
      data.pendingDeletes = [];
    }
    const pending = data.records.filter((record) => !record.synced);
    for (let i = 0; i < pending.length; i += 100) {
      const batch = pending.slice(i, i + 100);
      await cloud.push(batch);
      for (const record of batch) record.synced = true;
    }
    // reports made on other devices
    const remote = await cloud.fetchAll();
    const known = new Set(data.records.map((record) => record.clientId));
    for (const record of remote) {
      if (known.has(record.clientId) || data.pendingDeletes.includes(record.clientId)) continue;
      data.records.push({ ...record, localId: data.nextId++ });
    }
    data.records.sort((a, b) => String(b.detectedAt).localeCompare(String(a.detectedAt)));
    save();
    lastSync = { at: new Date().toISOString(), error: "" };
  } catch (error) {
    lastSync = { ...lastSync, error: error.message };
  } finally {
    syncing = false;
  }
  return syncStatus();
}

function syncStatus() {
  return {
    ...lastSync,
    pending: data.records.filter((record) => !record.synced).length + data.pendingDeletes.length,
  };
}

module.exports = { add, find, init, list, remove, search, sort, sync, syncStatus };
