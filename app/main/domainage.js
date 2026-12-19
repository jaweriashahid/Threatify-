// Domain age from RDAP (registration date). Most phishing domains are only
// days old. Results are cached locally and, when signed in, in Supabase.
const fs = require("fs");
const path = require("path");

const SECOND_LEVEL = new Set(["com", "co", "org", "net", "gov", "edu", "ac", "biz", "info", "web", "gob", "nic"]);
const CACHE_DAYS = 7;

let cache = null;
let cacheFile = null;
let cloud = null;

function init(dataDir, cloudModule) {
  cacheFile = path.join(dataDir, "domain-age.json");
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
  let value = String(url || "").trim().toLowerCase();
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

async function lookup(domain) {
  if (!domain) return { domain, registeredAt: null, status: "invalid" };
  if (fresh(cache[domain])) return { domain, ...cache[domain] };

  if (cloud && cloud.isSignedIn()) {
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
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      headers: { Accept: "application/rdap+json" },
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
      status = "not-registered";
    }
  } catch {
    status = "unknown";     // offline, or the registry has no RDAP (e.g. .pk)
  }

  const entry = { registeredAt, status, checkedAt: new Date().toISOString() };
  if (status !== "unknown") {
    cache[domain] = entry;
    saveCache();
    if (cloud && cloud.isSignedIn()) cloud.setDomainAge(domain, entry).catch(() => {});
  }
  return { domain, ...entry };
}

// Points and indicator for one URL's domain.
async function assess(url) {
  const domain = registeredDomain(hostOf(url));
  if (!domain) return { domain, points: 0, indicator: "" };
  const info = await lookup(domain);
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
