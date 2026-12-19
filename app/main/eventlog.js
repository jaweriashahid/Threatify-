// Reads logon events (4624 success, 4625 failure) from the Windows
// Security log. Only administrators may read that log, so just this one
// step asks for permission (UAC); the app itself does not run as admin.
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

const QUERY = "*[System[(EventID=4624 or EventID=4625)]]";
// GUID of the "Logon" audit subcategory (same on every Windows language)
const LOGON_AUDIT_GUID = "{0CCE9215-69AE-11D9-BED3-505054503030}";

let engine = null;
let workDir = "";

function init(engineRef, dataDir) {
  engine = engineRef;
  workDir = path.join(dataDir, "eventlog");
}

function run(file, args, timeout = 120000) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout, maxBuffer: 64 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          error.stderr = stderr;
          reject(error);
        } else {
          resolve(stdout);
        }
      });
  });
}

function readIfExists(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

// "Success and Failure" | "Success" | "Failure" | "No Auditing" (English);
// other languages are reported as unknown rather than guessed.
function auditStatus(text) {
  const line = text.split(/\r?\n/).find((item) => /logon|anmeld|connexion|inicio/i.test(item)) || text;
  if (/success and failure/i.test(line)) return "success-and-failure";
  if (/failure/i.test(line)) return "failure";
  if (/success/i.test(line)) return "success-only";
  if (/no auditing/i.test(line)) return "off";
  return "unknown";
}

async function analyzeFile(xmlFile, extra = {}) {
  const reply = await engine.request("analyze-login-events", xmlFile, 120000);
  return { ...reply, ...extra };
}

async function scanLive() {
  fs.mkdirSync(workDir, { recursive: true });
  const xmlFile = path.join(workDir, "logons.xml");
  const auditFile = path.join(workDir, "audit.txt");
  const errorFile = path.join(workDir, "error.txt");
  const script = path.join(workDir, "scan.cmd");
  for (const file of [xmlFile, auditFile, errorFile]) fs.rmSync(file, { force: true });

  fs.writeFileSync(script, [
    "@echo off",
    `wevtutil qe Security /q:"${QUERY}" /f:xml /rd:true /c:2000 > "%~dp0logons.xml" 2> "%~dp0error.txt"`,
    `auditpol /get /subcategory:${LOGON_AUDIT_GUID} > "%~dp0audit.txt" 2>&1`,
    "",
  ].join("\r\n"));

  const quoted = script.replace(/'/g, "''");
  try {
    await run("powershell.exe", [
      "-NoProfile", "-NonInteractive", "-Command",
      `Start-Process -FilePath '${quoted}' -Verb RunAs -Wait -WindowStyle Hidden`,
    ]);
  } catch (error) {
    const text = `${error.message} ${error.stderr || ""}`;
    if (/cancel/i.test(text)) {
      return { succeeded: false, errorMessage: "Administrator permission was not given, so the Security log was not read." };
    }
    return { succeeded: false, errorMessage: `Could not start the log reader: ${error.message}` };
  }

  const errorText = readIfExists(errorFile).trim();
  if (!fs.existsSync(xmlFile)) {
    return { succeeded: false, errorMessage: errorText || "Administrator permission was not given, so the Security log was not read." };
  }
  if (errorText && fs.statSync(xmlFile).size === 0) {
    return { succeeded: false, errorMessage: `wevtutil: ${errorText}` };
  }
  return analyzeFile(xmlFile, {
    source: "eventlog",
    audit: auditStatus(readIfExists(auditFile)),
  });
}

// .xml exported with wevtutil, or a saved .evtx log (no admin needed)
async function importFile(file) {
  if (/\.evtx$/i.test(file)) {
    fs.mkdirSync(workDir, { recursive: true });
    const xmlFile = path.join(workDir, "imported.xml");
    const xml = await run("wevtutil.exe", ["qe", file, "/lf:true", `/q:${QUERY}`, "/f:xml"]);
    fs.writeFileSync(xmlFile, xml);
    return analyzeFile(xmlFile, { source: "import", audit: "not-checked" });
  }
  return analyzeFile(file, { source: "import", audit: "not-checked" });
}

module.exports = { auditStatus, importFile, init, scanLive };
