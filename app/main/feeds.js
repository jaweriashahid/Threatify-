// Daily download of known-phishing URL lists into <data>/feeds/*.txt,
// then the C++ engine loads them into its hash table.
//  - OpenPhish community feed: free, no key
//  - URLhaus (abuse.ch): needs a free Auth-Key since October 2026
const fs = require("fs");
const path = require("path");

const OPENPHISH_URL = "https://openphish.com/feed.txt";
const urlhausUrl = (key) =>
  `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(key)}/recent.csv`;

let state = { updatedAt: null, sources: {}, loaded: null, error: "" };

function feedDir(dataDir) {
  return path.join(dataDir, "feeds");
}

async function download(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

// URLhaus CSV: # comment lines, then "id","dateadded","url","url_status",...
function urlsFromUrlhausCsv(text) {
  const urls = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith("#")) continue;
    const fields = line.match(/"([^"]*)"/g);
    if (fields && fields.length >= 3) urls.push(fields[2].slice(1, -1));
  }
  return urls;
}

function writeList(file, urls) {
  const lines = urls.map((url) => url.trim()).filter((url) => /^[a-z]+:\/\//i.test(url));
  if (!lines.length) throw new Error("feed was empty");
  fs.writeFileSync(file + ".tmp", lines.join("\n") + "\n");
  fs.renameSync(file + ".tmp", file);     // keep the last good copy on failure
  return lines.length;
}

async function update({ dataDir, engine, urlhausKey }) {
  const dir = feedDir(dataDir);
  fs.mkdirSync(dir, { recursive: true });
  const sources = { ...state.sources };
  const errors = [];

  try {
    const text = await download(OPENPHISH_URL);
    sources.openphish = writeList(path.join(dir, "openphish.txt"), text.split(/\r?\n/));
  } catch (error) {
    errors.push(`OpenPhish: ${error.message}`);
  }

  if (urlhausKey) {
    try {
      const text = await download(urlhausUrl(urlhausKey));
      sources.urlhaus = writeList(path.join(dir, "urlhaus.txt"), urlsFromUrlhausCsv(text));
    } catch (error) {
      errors.push(`URLhaus: ${error.message}`);
    }
  }

  state = {
    ...state,
    sources,
    updatedAt: errors.length && !Object.keys(sources).length ? state.updatedAt : new Date().toISOString(),
    error: errors.join("; "),
  };
  await reload({ dataDir, engine });
  return state;
}

async function reload({ dataDir, engine }) {
  const reply = await engine.request("blocklist-load", feedDir(dataDir));
  state.loaded = reply.succeeded ? {
    urls: reply.urls,
    keys: reply.keys,
    buckets: reply.buckets,
    loadFactor: reply.loadFactor,
    longestChain: reply.longestChain,
  } : null;
  return state;
}

function hasFeeds(dataDir) {
  try {
    return fs.readdirSync(feedDir(dataDir)).some((name) => name.endsWith(".txt"));
  } catch {
    return false;
  }
}

function status() {
  return state;
}

function restore(saved) {
  if (saved) state = { ...state, ...saved, loaded: null };
}

module.exports = { hasFeeds, reload, restore, status, update, urlsFromUrlhausCsv };
