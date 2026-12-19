const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const {
  startLocalClassifier,
  localClassifierStatus,
} = require("./ai/classifier");
const { aiHealth, getAiOpinion } = require("./ai");

const root = __dirname;
const publicDir = path.join(root, "public");
const executable = path.join(root, "threatify.exe");
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || "127.0.0.1";

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

function sendJson(response, status, value) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  response.end(JSON.stringify(value));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (body.length > 1024 * 1024) {
        reject(new Error("Request body is too large"));
        request.destroy();
      }
    });
    request.on("end", () => {
      try {
        const parsed = JSON.parse(body || "{}");
        if (typeof parsed.input !== "string") {
          reject(new Error("input must be a string"));
          return;
        }
        resolve(parsed.input);
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", reject);
  });
}

function analyze(moduleName, input) {
  if (!fs.existsSync(executable)) {
    throw new Error("threatify.exe is missing. Run build.bat first.");
  }
  const processResult = spawnSync(
    executable,
    ["--json", moduleName, input],
    { cwd: root, encoding: "utf8", windowsHide: true }
  );
  if (processResult.error) throw processResult.error;
  if (processResult.status !== 0 && !processResult.stdout) {
    throw new Error(processResult.stderr || "C++ analyzer failed");
  }
  try {
    return JSON.parse(processResult.stdout);
  } catch {
    throw new Error("C++ analyzer returned invalid JSON");
  }
}

function serveStatic(request, response) {
  const requestPath = request.url.split("?")[0];
  const relativePath = requestPath === "/" ? "index.html" : requestPath.slice(1);
  const filePath = path.resolve(publicDir, relativePath);
  if (!filePath.startsWith(publicDir + path.sep)) {
    sendJson(response, 403, { error: "Forbidden" });
    return;
  }
  fs.readFile(filePath, (error, content) => {
    if (error) {
      sendJson(response, 404, { error: "Not found" });
      return;
    }
    response.writeHead(200, {
      "Content-Type": mimeTypes[path.extname(filePath)] || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    response.end(content);
  });
}

const server = http.createServer(async (request, response) => {
  if (request.method === "GET" && request.url === "/api/health") {
    sendJson(response, 200, {
      ok: true,
      analyzer: "C++",
      ...aiHealth(),
      local: localClassifierStatus(),
    });
    return;
  }

  const match = request.method === "POST"
    ? request.url.match(/^\/api\/analyze\/(login|url|message|usb)$/)
    : null;
  if (match) {
    try {
      const input = await readJson(request);
      const ruleResult = analyze(match[1], input);
      if (match[1] === "url" || match[1] === "message") {
        const aiResult = await getAiOpinion(
          match[1],
          input,
          ruleResult
        );
        sendJson(response, 200, {
          ...ruleResult,
          ...aiResult,
          indicators: ruleResult.indicators,
        });
      } else {
        sendJson(response, 200, ruleResult);
      }
    } catch (error) {
      sendJson(response, 400, {
        succeeded: false,
        errorMessage: error.message,
      });
    }
    return;
  }

  if (request.method === "GET") {
    serveStatic(request, response);
    return;
  }

  sendJson(response, 404, { error: "Not found" });
});

startLocalClassifier();

server.listen(port, host, () => {
  console.log(`THREATIFY local dev server: http://${host}:${port}`);
});
