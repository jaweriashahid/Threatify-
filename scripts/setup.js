// One-time setup on a new PC: npm run setup
//
// Asks for a Supabase personal access token (or reads SUPABASE_ACCESS_TOKEN),
// finds the THREATIFY project, and writes:
//   threatify.conf  SUPABASE_URL + SUPABASE_PUBLISHABLE_KEY (cloud history)
//   .env            gemini_api_key from Supabase Vault (used by npm run eval)
// and saves the Gemini key as the Windows user variable
// THREATIFY_GEMINI_API_KEY, which the app reads (skip with --no-user-env).
//
// The token itself is never written anywhere. No secret is printed.
// Existing files are kept unless --force is given.
//
// Vault secrets this reads (names start with threatify_):
//   threatify_gemini_api_key -> gemini_api_key
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { execFileSync } = require("child_process");

const API = "https://api.supabase.com/v1";
const root = process.env.THREATIFY_SETUP_DIR || path.join(__dirname, "..");
const force = process.argv.includes("--force");
const userEnv = !process.argv.includes("--no-user-env");

const VAULT_TO_ENV = { threatify_gemini_api_key: "gemini_api_key" };

function askHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.stdoutMuted = true;
    rl._writeToOutput = (text) => {
      if (!rl.stdoutMuted || text.includes(question)) rl.output.write(text);
    };
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write("\n");
      resolve(answer.trim());
    });
  });
}

async function api(token, route, options = {}) {
  const response = await fetch(`${API}${route}`, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const text = await response.text();
  if (response.status === 401) throw new Error("the access token was refused (expired or wrong?)");
  if (!response.ok) throw new Error(`Supabase answered ${response.status}: ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

async function findProject(token) {
  if (process.env.SUPABASE_PROJECT_REF) return process.env.SUPABASE_PROJECT_REF;
  const projects = await api(token, "/projects");
  const matches = projects.filter((project) => /threatify/i.test(project.name));
  if (matches.length === 1) return matches[0].id || matches[0].ref;
  const names = projects.map((project) => `${project.name} (${project.id || project.ref})`).join(", ");
  throw new Error(`could not pick the THREATIFY project; set SUPABASE_PROJECT_REF. Projects: ${names || "none"}`);
}

async function publishableKey(token, ref) {
  const keys = await api(token, `/projects/${ref}/api-keys`);
  const key = keys.find((item) => item.type === "publishable") ||
    keys.find((item) => item.name === "anon");
  if (!key || !key.api_key) throw new Error("no publishable or anon key found for the project");
  return key.api_key;
}

async function vaultSecrets(token, ref) {
  const rows = await api(token, `/projects/${ref}/database/query`, {
    method: "POST",
    body: JSON.stringify({
      query: "select name, decrypted_secret from vault.decrypted_secrets where name like 'threatify\\_%'",
      read_only: false,
    }),
  });
  const secrets = {};
  for (const row of rows) secrets[row.name] = row.decrypted_secret;
  return secrets;
}

function writeFileOnce(file, content) {
  if (fs.existsSync(file) && !force) {
    console.log(`  kept     ${path.basename(file)} (already there; --force replaces it)`);
    return;
  }
  fs.writeFileSync(file, content, { mode: 0o600 });
  console.log(`  wrote    ${path.basename(file)}`);
}

(async () => {
  console.log("THREATIFY setup");
  let token = process.env.SUPABASE_ACCESS_TOKEN || "";
  if (!token) {
    console.log("Create a token at https://supabase.com/dashboard/account/tokens");
    token = await askHidden("Supabase access token (not shown): ");
  }
  if (!token) throw new Error("no access token given");

  const ref = await findProject(token);
  console.log(`  project  ${ref}`);
  const [key, secrets] = await Promise.all([publishableKey(token, ref), vaultSecrets(token, ref)]);

  writeFileOnce(path.join(root, "threatify.conf"),
    `SUPABASE_URL=https://${ref}.supabase.co\nSUPABASE_PUBLISHABLE_KEY=${key}\n`);

  const envLines = [];
  for (const [vaultName, envName] of Object.entries(VAULT_TO_ENV)) {
    if (secrets[vaultName]) envLines.push(`${envName}=${secrets[vaultName]}`);
    else console.log(`  missing  ${vaultName} in Vault`);
  }
  if (envLines.length) writeFileOnce(path.join(root, ".env"), envLines.join("\n") + "\n");

  const gemini = secrets.threatify_gemini_api_key;
  if (gemini && userEnv && process.platform === "win32") {
    // setx stores it for this Windows user; open a new terminal to see it
    execFileSync("setx", ["THREATIFY_GEMINI_API_KEY", gemini], { stdio: "ignore", windowsHide: true });
    console.log("  saved    THREATIFY_GEMINI_API_KEY for this Windows user (open a new terminal)");
  }
  console.log("Done. Next: npm run build, then npm run dev.");
})().catch((error) => {
  console.error(`Setup failed: ${error.message}`);
  process.exit(1);
});
