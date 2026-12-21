// Domain age from RDAP (registration date). Most phishing domains are only
// days old. Results are cached locally and, when signed in, in Supabase.
//
// Each top-level domain's own registry is asked directly, found through
// IANA's RDAP bootstrap file (https://data.iana.org/rdap/dns.json). The
// rdap.org redirector answers 403 to programs. A registry without RDAP
// (e.g. .pk) means "age unknown", never "not registered".
const fs = require("fs");
const path = require("path");

const SECOND_LEVEL = new Set(["com", "co", "org", "net", "gov", "edu", "ac", "biz", "info", "web", "gob", "nic"]);
// Zones such as ac.uk or gov.uk are run by someone other than the country's
// registry, so that registry's "not found" says nothing about them.
const OTHER_REGISTRY = new Set(["ac", "gov", "edu", "gob", "nic", "mil", "sch", "nhs", "police", "mod"]);
const CACHE_DAYS = 7;
const BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const HEADERS = { Accept: "application/rdap+json", "User-Agent": "THREATIFY/1.0 (desktop phishing checker)" };

let cache = null;
let cacheFile = null;
let bootstrapFile = null;
let bootstrap = null;          // { fetchedAt, servers: { tld: baseUrl } }
let cloud = null;

function init(dataDir, cloudModule) {
  cacheFile = path.join(dataDir, "domain-age.json");
  bootstrapFile = path.join(dataDir, "rdap-bootstrap.json");
  try {
    bootstrap = JSON.parse(fs.readFileSync(bootstrapFile, "utf8"));
  } catch {
    bootstrap = null;
  }
  cloud = cloudModule;
  try {
    cache = JSON.parse(fs.readFileSync(cacheFile, "utf8"));
  } catch {
    cache = {};
  }
}

function saveCache() {
  try {
    fs.writeFileSync(cacheFile, JSON.stringify(cache));
  } catch {
    // cache is only an optimisation
  }
}

function hostOf(url) {
  // browsers read a backslash in a web address as '/'
  let value = String(url || "").trim().toLowerCase().replace(/\\/g, "/");
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split(/[/?#]/)[0];
  value = value.slice(value.lastIndexOf("@") + 1).split(":")[0];
  return value.replace(/^www\./, "").replace(/\.$/, "");
}

// login.secure.example.com.pk -> example.com.pk (rough public-suffix rule)
function registeredDomain(host) {
  const labels = host.split(".").filter(Boolean);
  if (labels.length < 2) return "";
  if (/^\d+$/.test(labels[labels.length - 1])) return "";   // IP address
  const tld = labels[labels.length - 1];
  const second = labels[labels.length - 2];
  if (labels.length >= 3 && tld.length === 2 && SECOND_LEVEL.has(second)) {
    return labels.slice(-3).join(".");
  }
  return labels.slice(-2).join(".");
}

function fresh(entry) {
  return entry && Date.now() - new Date(entry.checkedAt).getTime() < CACHE_DAYS * 86400000;
}

async function registryFor(domain) {
  const stale = !bootstrap || Date.now() - new Date(bootstrap.fetchedAt).getTime() > CACHE_DAYS * 86400000;
  if (stale) {
    try {
      const response = await fetch(BOOTSTRAP_URL, { headers: HEADERS, signal: AbortSignal.timeout(6000) });
      if (response.ok) {
        const json = await response.json();
        const servers = {};
        for (const [tlds, urls] of json.services || []) {
          const url = (urls || []).find((item) => item.startsWith("https://")) || (urls || [])[0];
          if (url) for (const tld of tlds) servers[tld.toLowerCase()] = url.replace(/\/?$/, "/");
        }
        bootstrap = { fetchedAt: new Date().toISOString(), servers };
        try {
          fs.writeFileSync(bootstrapFile, JSON.stringify(bootstrap));
        } catch {
          // only a cache
        }
      }
    } catch {
      // offline: use the old list if there is one
    }
  }
  if (!bootstrap) return null;
  const tld = domain.slice(domain.lastIndexOf(".") + 1);
  return bootstrap.servers[tld] || "";
}

// options.useCloud: false keeps the domain out of Supabase (clipboard
// text without consent)
async function lookup(domain, options = {}) {
  if (!domain) return { domain, registeredAt: null, status: "invalid" };
  if (fresh(cache[domain])) return { domain, ...cache[domain] };
  const useCloud = options.useCloud !== false && cloud && cloud.isSignedIn();

  if (useCloud) {
    const remote = await cloud.getDomainAge(domain).catch(() => null);
    if (remote && fresh(remote)) {
      cache[domain] = remote;
      saveCache();
      return { domain, ...remote };
    }
  }

  let registeredAt = null;
  let status = "unknown";
  try {
    const server = await registryFor(domain);
    if (!server) throw new Error("no RDAP service for this ending");
    const response = await fetch(`${server}domain/${encodeURIComponent(domain)}`, {
      headers: HEADERS,
      signal: AbortSignal.timeout(6000),
    });
    if (response.ok) {
      const data = await response.json();
      const event = (data.events || []).find((item) => item.eventAction === "registration");
      if (event && event.eventDate) {
        registeredAt = event.eventDate;
        status = "found";
      }
    } else if (response.status === 404) {
      const labels = domain.split(".");
      status = labels.length >= 3 && OTHER_REGISTRY.has(labels[labels.length - 2])
        ? "unknown" : "not-registered";
    }
  } catch {
    status = "unknown";     // offline, or the registry has no RDAP (e.g. .pk)
  }

  const entry = { registeredAt, status, checkedAt: new Date().toISOString() };
  if (status !== "unknown") {
    cache[domain] = entry;
    saveCache();
    if (useCloud) cloud.setDomainAge(domain, entry).catch(() => {});
  }
  return { domain, ...entry };
}

// Points and indicator for one URL's domain.
async function assess(url, options = {}) {
  const domain = registeredDomain(hostOf(url));
  if (!domain) return { domain, points: 0, indicator: "" };
  const info = await lookup(domain, options);
  if (info.status === "not-registered") {
    return { domain, points: 2, indicator: `${domain} is not a registered domain` };
  }
  if (!info.registeredAt) {
    return { domain, points: 0, indicator: `${domain}: age unknown` };
  }
  const days = Math.floor((Date.now() - new Date(info.registeredAt).getTime()) / 86400000);
  if (days < 30) return { domain, days, points: 4, indicator: `${domain} registered ${days} day${days === 1 ? "" : "s"} ago` };
  if (days < 180) return { domain, days, points: 1, indicator: `${domain} registered ${days} days ago` };
  return { domain, days, points: 0, indicator: "" };
}

module.exports = { assess, hostOf, init, lookup, registeredDomain };
