// Supabase: sign-in, the incidents table and the per-user domain-age cache.
// Uses only the publishable key; row-level security keeps each user's
// rows private. The service_role key must never be used in this app.
const fs = require("fs");
const os = require("os");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");
const settings = require("./settings");

let client = null;
let config = null;
let session = null;

// threatify.conf (KEY=value lines) next to the app, or environment variables
function readConfig(resourceRoot) {
  const values = {};
  for (const file of [path.join(resourceRoot, "threatify.conf")]) {
    try {
      for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
        const match = line.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/);
        if (match) values[match[1]] = match[2];
      }
    } catch {
      // optional file
    }
  }
  const url = process.env.THREATIFY_SUPABASE_URL || values.SUPABASE_URL || "";
  const key = process.env.THREATIFY_SUPABASE_PUBLISHABLE_KEY || values.SUPABASE_PUBLISHABLE_KEY || "";
  if (!url || !key || url.includes("your-project") || key.includes("your-")) return null;
  return { url, key };
}

// supabase-js session storage, encrypted through settings.setSecret
const storage = {
  getItem: (name) => {
    const all = settings.getSecret("supabaseStorage");
    return all ? (JSON.parse(all)[name] ?? null) : null;
  },
  setItem: (name, value) => {
    const all = JSON.parse(settings.getSecret("supabaseStorage") || "{}");
    all[name] = value;
    settings.setSecret("supabaseStorage", JSON.stringify(all));
  },
  removeItem: (name) => {
    const all = JSON.parse(settings.getSecret("supabaseStorage") || "{}");
    delete all[name];
    settings.setSecret("supabaseStorage", JSON.stringify(all));
  },
};

async function init(resourceRoot) {
  config = readConfig(resourceRoot);
  if (!config) return;
  client = createClient(config.url, config.key, {
    auth: {
      storage,
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: false,
    },
  });
  client.auth.onAuthStateChange((_event, value) => {
    session = value;
  });
  const { data } = await client.auth.getSession();
  session = data.session;
}

function isConfigured() {
  return Boolean(client);
}

function isSignedIn() {
  return Boolean(client && session && session.user);
}

function status() {
  return {
    configured: isConfigured(),
    signedIn: isSignedIn(),
    email: isSignedIn() ? session.user.email : "",
  };
}

function requireClient() {
  if (!client) throw new Error("Supabase is not set up: add threatify.conf");
}

async function signIn(email, password) {
  requireClient();
  const { data, error } = await client.auth.signInWithPassword({ email, password });
  if (error) throw new Error(error.message);
  session = data.session;
  return status();
}

async function signUp(email, password) {
  requireClient();
  const { data, error } = await client.auth.signUp({ email, password });
  if (error) throw new Error(error.message);
  session = data.session;
  return {
    ...status(),
    confirmEmail: !data.session,     // project requires email confirmation
  };
}

async function signOut() {
  if (client) await client.auth.signOut();
  session = null;
  return status();
}

function toRow(record) {
  return {
    client_id: record.clientId,
    device_name: os.hostname(),
    local_id: record.localId,
    category: record.module,
    description: record.title,
    module: record.module,
    source: record.source,
    rule_score: record.ruleScore,
    ai_source: record.aiSource,
    ai_verdict: record.aiVerdict,
    ai_confidence: record.aiConfidence,
    score: record.score,
    risk_level: record.riskLevel,
    indicators: record.indicators.slice(0, 20),
    input_preview: record.title,
    detected_at: record.detectedAt,
  };
}

function fromRow(row) {
  return {
    clientId: row.client_id || `cloud-${row.id}`,
    module: row.module || String(row.category || "").toLowerCase(),
    source: row.source || "manual",
    title: row.input_preview || row.description || "",
    ruleScore: row.rule_score ?? row.score,
    aiSource: row.ai_source || "none",
    aiVerdict: row.ai_verdict || "",
    aiConfidence: row.ai_confidence || 0,
    score: row.score,
    riskLevel: row.risk_level,
    indicators: row.indicators || [],
    detectedAt: row.detected_at,
    device: row.device_name || "",
    synced: true,
  };
}

// Sends unsynced records in one batch. A record already in the table
// (same client_id) is skipped, so retrying after a network error is safe.
async function push(records) {
  if (!isSignedIn() || !records.length) return 0;
  const { error } = await client
    .from("incidents")
    .upsert(records.map(toRow), { onConflict: "client_id", ignoreDuplicates: true });
  if (error) throw new Error(error.message);
  return records.length;
}

async function fetchAll(limit = 500) {
  if (!isSignedIn()) return [];
  const { data, error } = await client
    .from("incidents")
    .select("*")
    .order("detected_at", { ascending: false })
    .limit(limit);
  if (error) throw new Error(error.message);
  return data.map(fromRow);
}

async function remove(clientIds) {
  if (!isSignedIn() || !clientIds.length) return;
  const { error } = await client.from("incidents").delete().in("client_id", clientIds);
  if (error) throw new Error(error.message);
}

async function getDomainAge(domain) {
  const { data, error } = await client
    .from("domain_age_cache")
    .select("registered_at, status, checked_at")
    .eq("domain", domain)
    .maybeSingle();
  if (error || !data) return null;
  return { registeredAt: data.registered_at, status: data.status, checkedAt: data.checked_at };
}

async function setDomainAge(domain, entry) {
  const { error } = await client.from("domain_age_cache").upsert({
    domain,
    registered_at: entry.registeredAt,
    status: entry.status,
    checked_at: entry.checkedAt,
  }, { onConflict: "user_id,domain" });
  if (error) throw new Error(error.message);
}

module.exports = {
  fetchAll, getDomainAge, init, isConfigured, isSignedIn, push, remove,
  setDomainAge, signIn, signOut, signUp, status,
};
