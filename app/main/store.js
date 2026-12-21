// Local copy of every report, so the app works offline. Records not yet
// in Supabase are marked synced:false and pushed in batches. History
// search and sort run in the C++ engine (linked list, linear search,
// bubble sort) on a file written in ReportManager's format.
//
// Each record has an owner: the Supabase user id it belongs to, or null
// when it was made while nobody was signed in. Only the signed-in
// account's records (plus ownerless ones) are shown, uploaded or deleted,
// so a second person signing in on the same PC never sees or receives
// the first person's history. localOnly records (copied clipboard text
// without cloud consent) are never uploaded.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { cleanText } = require("./text");

let file = null;
let historyFile = null;
let data = { nextId: 1, records: [], pendingDeletes: [] };
let engine = null;
let cloud = null;
let syncing = false;
let syncRun = null;
let lastSync = { at: null, error: "" };
let localOnlyRule = () => false;

function setLocalOnlyRule(rule) {
  localOnlyRule = rule;
}

function currentOwner() {
  return cloud && cloud.isSignedIn() && cloud.userId ? cloud.userId() || null : null;
}

function visible(record) {
  return !record.owner || record.owner === currentOwner();
}

// pending deletes were plain ids before owners existed
function deleteEntry(entry) {
  return typeof entry === "string" ? { id: entry, owner: null } : entry;
}

function time(value) {
  const ms = new Date(value).getTime();
  return Number.isNaN(ms) ? 0 : ms;
}

function init(dataDir, engineRef, cloudRef) {
  file = path.join(dataDir, "reports.json");
  historyFile = path.join(dataDir, "history.txt");
  engine = engineRef;
  cloud = cloudRef;
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return;           // first run
  }
  try {
    const saved = JSON.parse(text);
    data = {
      nextId: Number(saved.nextId) || 1,
      records: Array.isArray(saved.records) ? saved.records : [],
      pendingDeletes: Array.isArray(saved.pendingDeletes) ? saved.pendingDeletes.map(deleteEntry) : [],
    };
  } catch {
    // keep the unreadable file instead of overwriting the history with it
    fs.copyFileSync(file, `${file}.corrupt-${Date.now()}`);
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
    owner: currentOwner(),
    localOnly: Boolean(localOnlyRule(fields)),
    title: cleanText(fields.title, 300),
    indicators: (fields.indicators || []).slice(0, 20).map((item) => cleanText(item, 300)),
  };
  data.records.unshift(record);
  save();
  sync().catch(() => {});
  return record;
}

function list() {
  return data.records.filter(visible);
}

function find(clientId) {
  return data.records.find((record) => record.clientId === clientId && visible(record));
}

async function remove(clientId) {
  const record = find(clientId);
  if (!record) return false;
  data.records = data.records.filter((item) => item !== record);
  // a record being uploaded right now can reach the cloud after this
  // point, so it is deleted there as well
  if (!record.localOnly && (record.synced || syncing)) {
    data.pendingDeletes.push({ id: clientId, owner: record.owner || currentOwner() });
  }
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
  const lines = list().map((record) => {
    const indicators = (record.indicators || []).slice(0, 10);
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
  const map = new Map(list().map((record) => [record.localId, record]));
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

// localOnly is fixed when the record is made (no consent then = never
// uploaded); the rule is asked again now, so withdrawing consent before
// the upload also keeps it here.
function uploadable(record, owner) {
  return !record.synced && !record.localOnly && !record.uploadError &&
    !localOnlyRule(record) && (!record.owner || record.owner === owner);
}

// Postgres refused the data itself (class 22: bad value, 23: constraint),
// as opposed to the network or the session.
function isDataError(error) {
  return /^2[23]/.test(String(error.code || ""));
}

function ownDelete(entry, owner) {
  return !entry.owner || entry.owner === owner;
}

// resolves when no sync is running (sign-in and sign-out wait for it)
function idle() {
  return syncRun ? syncRun.catch(() => {}) : Promise.resolve();
}

function sync() {
  if (syncing || !cloud || !cloud.isSignedIn()) return Promise.resolve(syncStatus());
  syncRun = runSync().finally(() => {
    syncRun = null;
  });
  return syncRun;
}

async function runSync() {
  const owner = currentOwner();
  syncing = true;
  // after every network wait: still the same account?
  const sameAccount = () => {
    if (currentOwner() !== owner) throw new Error("The signed-in account changed during sync");
  };
  try {
    // records synced before owners were recorded belong to this account
    for (const record of data.records) {
      if (record.synced && !record.owner) record.owner = owner;
    }

    // deletes made under this account; ones added meanwhile stay queued
    const deletes = data.pendingDeletes.filter((entry) => ownDelete(entry, owner));
    if (deletes.length) {
      await cloud.remove(deletes.map((entry) => entry.id), owner);
      sameAccount();
      data.pendingDeletes = data.pendingDeletes.filter((entry) => !deletes.includes(entry));
    }

    const pending = data.records.filter((record) => uploadable(record, owner));
    for (let i = 0; i < pending.length; i += 100) {
      const batch = pending.slice(i, i + 100);
      try {
        await cloud.push(batch, owner);
      } catch (error) {
        if (!isDataError(error)) throw error;
        // one bad row must not block the rest: send them one by one and
        // set aside the rows the database refuses
        for (const record of batch) {
          try {
            await cloud.push([record], owner);
          } catch (rowError) {
            if (!isDataError(rowError)) throw rowError;
            record.uploadError = rowError.message;
          }
        }
      }
      sameAccount();
      for (const record of batch) {
        if (record.uploadError) continue;
        record.synced = true;
        record.owner = owner;
      }
    }

    const limit = cloud.FETCH_LIMIT || 500;
    const remote = await cloud.fetchAll(limit, owner);
    sameAccount();
    const remoteIds = new Set(remote.map((record) => record.clientId));
    const pendingIds = new Set(data.pendingDeletes.map((entry) => entry.id));
    // fewer rows than the limit = the whole cloud history; otherwise only
    // records at least as new as the oldest fetched row can be judged
    const complete = remote.length < limit;
    const oldestFetched = remote.length ? time(remote[remote.length - 1].detectedAt) : 0;

    // deleted on another device: this account's synced records that the
    // cloud no longer has
    data.records = data.records.filter((record) => {
      if (!record.synced || record.owner !== owner || remoteIds.has(record.clientId)) return true;
      return !complete && time(record.detectedAt) < oldestFetched;
    });

    // reports made on other devices
    const known = new Set(data.records.map((record) => record.clientId));
    for (const record of remote) {
      if (known.has(record.clientId) || pendingIds.has(record.clientId)) continue;
      data.records.push({ ...record, owner, localId: data.nextId++ });
    }
    data.records.sort((a, b) => time(b.detectedAt) - time(a.detectedAt));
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
  const owner = currentOwner();
  // stays visible for as long as such reports exist, not just one sync
  const refused = data.records.filter((record) => record.uploadError && visible(record)).length;
  const refusedNote = refused
    ? `${refused} report${refused === 1 ? " was" : "s were"} refused by the database and kept on this PC`
    : "";
  return {
    ...lastSync,
    error: lastSync.error && !lastSync.error.includes("refused by the database") ? lastSync.error : refusedNote,
    pending: data.records.filter((record) => uploadable(record, owner)).length +
      data.pendingDeletes.filter((entry) => ownDelete(entry, owner)).length,
  };
}

module.exports = {
  add, find, idle, init, list, remove, search, setLocalOnlyRule, sort, sync, syncStatus,
};
