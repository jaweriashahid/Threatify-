// Reads logon events (4624 success, 4625 failure) from the Windows
// Security log. Only administrators may read that log, so just this one
// step asks for permission (UAC); the app itself does not run as admin.
const crypto = require("crypto");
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
// other languages are reported as unknown rather than guessed. auditpol
// prints the category ("Logon/Logoff") on its own line before the
// subcategory line that holds the setting, so take the setting line.
function auditStatus(text) {
  const lines = String(text).split(/\r?\n/);
  const line = lines.find((item) => /success|failure|no auditing/i.test(item) && !/^\s*category/i.test(item)) || "";
  if (/success and failure/i.test(line)) return "success-and-failure";
  if (/failure/i.test(line)) return "failure";
  if (/success/i.test(line)) return "success-only";
  if (/no auditing/i.test(line)) return "off";
  return "unknown";
}

// wevtutil is asked for the newest LIVE_LIMIT logon events; say so when
// that limit was reached, so older events are not assumed to be checked.
const LIVE_LIMIT = 2000;

async function analyzeFile(xmlFile, extra = {}, limited = false) {
  const reply = await engine.request("analyze-login-events", xmlFile, 120000);
  if (limited && reply && reply.succeeded !== false) {
    let events = 0;
    try { events = (fs.readFileSync(xmlFile, "utf8").match(/<Event[ >]/g) || []).length; } catch {}
    if (events >= LIVE_LIMIT) {
      const note = `only the newest ${LIVE_LIMIT.toLocaleString("en-US")} logon events were read; older ones were not checked`;
      reply.indicators = [note, ...(reply.indicators || [])].slice(0, 10);
    }
  }
  return { ...reply, ...extra };
}

// The administrator step is one PowerShell command passed inline
// (-EncodedCommand), so there is no script file another program could
// swap while the permission prompt is open. It writes only inside a folder
// it creates itself under C:\Windows\Temp, whose parents ordinary users
// cannot replace with links. If that folder already exists (someone made
// it first, maybe as a link) it stops before writing anything. The folder
// is locked to Administrators and SYSTEM, plus read and delete (and
// file attributes, which Node needs to delete) for the
// user who started the scan, so nothing can be swapped inside it.
function elevatedScript(dir, userSid) {
  const quoted = dir.replace(/'/g, "''");
  if (!/^S-1-[0-9-]+$/.test(userSid)) throw new Error("bad user SID");
  return [
    "$ErrorActionPreference = 'Stop'",
    `$d = '${quoted}'`,
    // New-Item fails when anything already has this name
    "try { $null = New-Item -ItemType Directory -Path $d } catch { exit 3 }",
    "if (([IO.DirectoryInfo]$d).Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 3 }",
    "$acl = New-Object System.Security.AccessControl.DirectorySecurity",
    "$acl.SetAccessRuleProtection($true, $false)",
    "$all = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'",
    "$none = [System.Security.AccessControl.PropagationFlags]::None",
    "$allow = [System.Security.AccessControl.AccessControlType]::Allow",
    "foreach ($sid in 'S-1-5-18','S-1-5-32-544') { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', $all, $none, $allow))) }",
    `$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('${userSid}')), 'ReadAndExecute, Delete, WriteAttributes', $all, $none, $allow)))`,
    "([IO.DirectoryInfo]$d).SetAccessControl($acl)",
    `Start-Process -FilePath wevtutil.exe -ArgumentList 'qe','Security','/q:"${QUERY}"','/f:xml','/rd:true','/c:${LIVE_LIMIT}' ` +
      "-RedirectStandardOutput (Join-Path $d 'logons.xml') -RedirectStandardError (Join-Path $d 'error.txt') -NoNewWindow -Wait",
    `Start-Process -FilePath auditpol.exe -ArgumentList '/get','/subcategory:${LOGON_AUDIT_GUID}' ` +
      "-RedirectStandardOutput (Join-Path $d 'audit.txt') -NoNewWindow -Wait",
  ].join("\n");
}

function encoded(script) {
  return Buffer.from(script, "utf16le").toString("base64");
}

async function currentUserSid() {
  // full path: Git for Windows puts its own whoami on some PATHs
  const whoami = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "whoami.exe");
  const out = await run(whoami, ["/user", "/fo", "csv", "/nh"], 15000);
  const match = /"(S-1-[0-9-]+)"/.exec(out);
  if (!match) throw new Error("could not read the Windows user id");
  return match[1];
}

async function scanLive() {
  fs.mkdirSync(workDir, { recursive: true });
  // older versions kept scan folders here
  for (const name of fs.readdirSync(workDir)) {
    if (name.startsWith("scan-") || name === "scan.cmd") fs.rmSync(path.join(workDir, name), { recursive: true, force: true });
  }
  let userSid;
  try {
    userSid = await currentUserSid();
  } catch (error) {
    return { succeeded: false, errorMessage: `Could not start the log reader: ${error.message}` };
  }
  const windowsTemp = path.join(process.env.SystemRoot || "C:\\Windows", "Temp");
  const dir = path.join(windowsTemp, `threatify-scan-${crypto.randomBytes(12).toString("hex")}`);
  try {
    return await scanInto(dir, userSid);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 });
  }
}

async function scanInto(dir, userSid) {
  const xmlFile = path.join(dir, "logons.xml");
  const auditFile = path.join(dir, "audit.txt");
  const errorFile = path.join(dir, "error.txt");

  try {
    await run("powershell.exe", [
      "-NoProfile", "-NonInteractive", "-Command",
      "Start-Process -FilePath powershell.exe -Verb RunAs -Wait -WindowStyle Hidden " +
        `-ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','${encoded(elevatedScript(dir, userSid))}'`,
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
  }, true);
}

// .xml exported with wevtutil, or a saved .evtx log (no admin needed)
async function importFile(file) {
  if (/\.evtx$/i.test(file)) {
    fs.mkdirSync(workDir, { recursive: true });
    const xmlFile = path.join(workDir, "imported.xml");
    // newest 2,000 events, like the live scan; a full Security log can
    // be larger than the output buffer
    const xml = await run("wevtutil.exe", ["qe", file, "/lf:true", `/q:${QUERY}`, "/f:xml", "/rd:true", `/c:${LIVE_LIMIT}`]);
    fs.writeFileSync(xmlFile, xml);
    return analyzeFile(xmlFile, { source: "import", audit: "not-checked" }, true);
  }
  return analyzeFile(file, { source: "import", audit: "not-checked" });
}

module.exports = { auditStatus, elevatedScript, importFile, init, scanLive };
