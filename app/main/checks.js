// Runs one check end to end:
//   C++ rules (+ blocklist hash table) -> domain age -> AI opinion -> report
const { getAiOpinion, riskForScore } = require("../../ai");
const domainAge = require("./domainage");
const { cleanText } = require("./text");

let engine = null;
let store = null;

function init(engineRef, storeRef) {
  engine = engineRef;
  store = storeRef;
}

// http(s) and www. links, and bare domains with a common ending
// (paypa1-login.xyz/login), like the engine's link finder.
const BARE_ENDINGS = "com|net|org|info|biz|xyz|top|site|online|live|app|io|co|me|us|uk|pk|in|ru|cn|tk|ml|ga|cf|gq|shop|store|link|click|club|vip|icu|buzz|cc|ly|ws|pw|su|de|ae|sa|ng|website|page|support|help|cfd|sbs|rest|bond|today|world|best|lol|monster|quest|life|fun|space|tech|cloud|digital|services|center|pro|mobi";
const LINK_PATTERN = new RegExp(
  `(?:\\bhttps?:\\/\\/|\\bwww\\.)[^\\s<>"'()\u201c\u201d\u2018\u2019]+|(?<![@\\w.-])[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:${BARE_ENDINGS})(?![\\w-])(?:\\/[^\\s<>"'()\u201c\u201d\u2018\u2019]*)?`,
  "gi");
const MAX_AGE_LOOKUPS = 8;

function linksIn(text, limit = MAX_AGE_LOOKUPS) {
  const seen = new Set();
  const links = [];
  for (const match of String(text).matchAll(LINK_PATTERN)) {
    const link = match[0].replace(/[.,;:!?]+$/, "");
    const domain = domainAge.registeredDomain(domainAge.hostOf(link));
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    links.push(link);
    if (links.length >= limit) break;
  }
  return links;
}

// Adds domain-age points for the URL itself or the links in the text.
async function addDomainAge(moduleName, input, rule, options = {}) {
  // for email: the decoded text first (base64 bodies), then the raw body
  // for href values; the headers are skipped so their links don't count
  let source = input;
  if (moduleName === "email") {
    const blank = input.search(/\r?\n\r?\n/);
    source = `${rule.bodyText || ""} ${blank >= 0 ? input.slice(blank) : ""}`;
  }
  const links = moduleName === "url" ? [input] : linksIn(source);
  let points = 0;
  const indicators = [];
  const results = await Promise.all(links.map((link) => domainAge.assess(link, { useCloud: !options.private }).catch(() => null)));
  for (const result of results) {
    if (!result) continue;
    points = Math.max(points, result.points);
    if (result.indicator && (result.points > 0 || moduleName === "url")) {
      indicators.push(result.indicator);
    }
  }
  return {
    score: rule.score + points,
    indicators: [...rule.indicators, ...indicators],
  };
}

function titleFor(moduleName, input, rule) {
  if (moduleName === "email") {
    const from = rule.fromDomain ? ` (from ${rule.fromDomain})` : "";
    return (rule.subject || "(no subject)") + from;
  }
  return cleanText(String(input).replace(/\s+/g, " ").trim(), 300);
}

function aiText(moduleName, input, rule) {
  if (moduleName !== "email") return input;
  return `From: ${rule.fromName || ""} <${rule.fromDomain || "unknown"}>\n` +
    `Subject: ${rule.subject || ""}\n\n${rule.bodyText || ""}`;
}

// moduleName: url | message | email
// options: { source, mode, save, private } (private: copied text without
// cloud consent; its domains are not stored in Supabase)
async function analyzeText(moduleName, input, options = {}) {
  const text = String(input || "");
  if (!text.trim()) return { succeeded: false, errorMessage: "Nothing to check" };

  const rule = await engine.request(`analyze-${moduleName}`, text);
  if (!rule.succeeded) return rule;

  const reputation = await addDomainAge(moduleName, text, rule, options);
  const ruleResult = {
    score: reputation.score,
    riskLevel: riskForScore(reputation.score),
    indicators: reputation.indicators,
  };
  const ai = await getAiOpinion(moduleName, aiText(moduleName, text, rule), ruleResult, {
    mode: options.mode,
  });

  const result = {
    succeeded: true,
    module: moduleName,
    source: options.source || "manual",
    title: titleFor(moduleName, text, rule),
    indicators: ruleResult.indicators,
    ...ai,
    subject: rule.subject,
    fromDomain: rule.fromDomain,
    attachments: rule.attachments,
  };
  if (options.save !== false) result.record = saveReport(result);
  return result;
}

function saveReport(result) {
  if (!(result.score > 0)) return null;
  // the clipboard watcher keeps only what it would notify about, so
  // ordinary copied text does not fill History
  if (result.source === "clipboard" && !["Medium", "High"].includes(result.riskLevel)) return null;
  return store.add({
    module: result.module,
    source: result.source,
    title: result.title,
    ruleScore: result.ruleScore,
    aiSource: result.aiSource,
    aiVerdict: result.verdict,
    aiConfidence: result.confidence,
    score: result.score,
    riskLevel: result.riskLevel,
    indicators: [...result.indicators, ...(result.reasons || []).map((reason) => `AI: ${reason}`)],
  });
}

module.exports = { analyzeText, init, linksIn, saveReport };
