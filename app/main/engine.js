// Bridge to the C++ engine running as `threatify.exe --serve`.
// One request per line: id<TAB>command<TAB>argument, one JSON line back.
// No Electron imports, so tests/ai-eval.js can use it too.
const { spawn } = require("child_process");
const readline = require("readline");

function escapeArgument(value) {
  return String(value ?? "")
    .replace(/\\/g, "\\\\")
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t");
}

class Engine {
  constructor(executable, cwd) {
    this.executable = executable;
    this.cwd = cwd;
    this.child = null;
    this.nextId = 1;
    this.pending = new Map();
    this.onRestart = null;
    this.stopped = false;
  }

  start() {
    this.stopped = false;
    const child = spawn(this.executable, ["--serve"], {
      cwd: this.cwd,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child = child;
    readline.createInterface({ input: child.stdout }).on("line", (line) => {
      let reply;
      try {
        reply = JSON.parse(line);
      } catch {
        return;
      }
      const waiting = this.pending.get(String(reply.id));
      if (!waiting) return;
      this.pending.delete(String(reply.id));
      clearTimeout(waiting.timer);
      waiting.resolve(reply);
    });
    child.stderr.on("data", (chunk) => console.error("[engine]", String(chunk).trim()));
    child.on("exit", (code) => {
      for (const waiting of this.pending.values()) {
        clearTimeout(waiting.timer);
        waiting.reject(new Error(`C++ engine stopped (exit ${code})`));
      }
      this.pending.clear();
      if (this.child === child) this.child = null;
      if (!this.stopped) {
        // restart after a crash; the app reloads the blocklist afterwards
        setTimeout(() => {
          if (this.stopped) return;
          this.start();
          if (this.onRestart) this.onRestart();
        }, 500);
      }
    });
    child.on("error", (error) => console.error("[engine] cannot start:", error.message));
  }

  request(command, argument = "", timeoutMs = 30000) {
    if (!this.child) this.start();
    const id = String(this.nextId++);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`C++ engine did not answer ${command} in time`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(`${id}\t${command}\t${escapeArgument(argument)}\n`);
    });
  }

  stop() {
    this.stopped = true;
    if (this.child) {
      this.child.stdin.end();
      this.child.kill();
      this.child = null;
    }
  }
}

module.exports = { Engine, escapeArgument };
