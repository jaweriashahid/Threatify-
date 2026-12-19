const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const { pipeline, env } = require("@huggingface/transformers");
const { classify } = require("../ai/classifier");
const { getAiOpinion } = require("../ai");

const root = path.resolve(__dirname, "..");
const executable = path.join(root, "threatify.exe");
env.localModelPath = path.join(root, "models");
env.allowRemoteModels = false;
env.allowLocalModels = true;

function readCases(filePath, separator) {
  return fs.readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.startsWith("#"))
    .map((line) => {
      const parts = line.split(separator);
      const label = Number(parts.shift());
      const text = parts.join(separator);
      return { label, text };
    });
}

function ruleAnalyze(moduleName, text) {
  const result = spawnSync(
    executable,
    ["--json", moduleName, text],
    { cwd: root, encoding: "utf8", windowsHide: true }
  );
  if (result.error) throw result.error;
  if (!result.stdout) throw new Error(result.stderr || "C++ analyzer failed");
  return JSON.parse(result.stdout);
}

function metrics(cases, classifyResult) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const misses = [];
  const falseAlarms = [];
  for (const item of cases) {
    const got = classifyResult(item.text);
    if (got && item.label === 1) ++tp;
    else if (got) {
      ++fp;
      falseAlarms.push(item.text);
    } else if (item.label === 0) ++tn;
    else {
      ++fn;
      misses.push(item.text);
    }
  }
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  return { tp, fp, tn, fn, precision, recall, misses, falseAlarms };
}

// the same text the desktop app sends to the AI for an email
function aiTextFor(moduleName, text, rule) {
  if (moduleName !== "email") return text;
  return `From: ${rule.fromName || ""} <${rule.fromDomain || ""}>\n` +
    `Subject: ${rule.subject || ""}\n\n${rule.bodyText || ""}`;
}

function readEmailCases(folder) {
  return fs.readdirSync(folder)
    .filter((name) => name.endsWith(".eml"))
    .sort()
    .map((name) => ({
      label: name.startsWith("phish_") ? 1 : 0,
      text: fs.readFileSync(path.join(folder, name), "latin1"),
      name,
    }));
}

// Gemini's free tier allows about 15 requests a minute. Without a pause
// most "Gemini" answers would silently be the local fallback.
const GEMINI_PAUSE_MS = Number(process.env.THREATIFY_EVAL_GEMINI_PAUSE_MS || 4500);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function evaluate(cases, moduleName, mode) {
  process.env.THREATIFY_AI = mode;
  const rows = [];
  for (const item of cases) {
    if (mode === "auto" && rows.length) await pause(GEMINI_PAUSE_MS);
    const rule = ruleAnalyze(moduleName, item.text);
    let finalResult = rule;
    if (mode !== "off") {
      finalResult = await getAiOpinion(moduleName, aiTextFor(moduleName, item.text, rule), rule, { mode });
    }
    rows.push({
      label: item.label,
      text: item.text,
      rule,
      finalResult,
    });
  }

  const sources = {};
  for (const row of rows) {
    const source = row.finalResult.aiSource || "none";
    sources[source] = (sources[source] || 0) + 1;
  }
  const result = metrics(rows.map((row) => ({
    label: row.label,
    text: row.text,
  })), (text) => {
    const row = rows.find((candidate) => candidate.text === text);
    // emails always get a few points (e.g. missing authentication
    // headers), so they use the Medium threshold even for rules only
    if (mode === "off" && moduleName !== "email") return row.rule.score > 0;
    return row.finalResult.score >= 4;
  });
  result.sources = sources;
  return result;
}

function printMetrics(name, result) {
  console.log(
    `${name.padEnd(20)} TP=${result.tp} FP=${result.fp} ` +
    `TN=${result.tn} FN=${result.fn} ` +
    `precision=${(result.precision * 100).toFixed(1)}% ` +
    `recall=${(result.recall * 100).toFixed(1)}%`
  );
  const answered = Object.entries(result.sources || {})
    .filter(([source]) => source !== "none")
    .map(([source, count]) => `${source} ${count}`);
  if (answered.length) console.log(`  AI answers: ${answered.join(", ")}`);
  const short = (text) => text.replace(/\s+/g, " ").slice(0, 80);
  if (result.falseAlarms.length) {
    console.log("  false alarms:", result.falseAlarms.slice(0, 3).map(short).join(" | "));
  }
  if (result.misses.length) {
    console.log("  misses:", result.misses.slice(0, 3).map(short).join(" | "));
  }
}

async function compareQuantizedAndFull(cases) {
  const fullModel = path.join(root, "models", "bert-small-phishing",
    "onnx", "model.onnx");
  if (!fs.existsSync(fullModel)) {
    console.log("q8 vs full model: skipped (full model not present)");
    return;
  }

  const fullClassifier = await pipeline(
    "text-classification",
    "bert-small-phishing",
    { dtype: "fp32" }
  );
  let agreements = 0;
  for (const item of cases) {
    const q8 = await classify(item.text);
    const fullOutput = await fullClassifier(item.text, {
      truncation: true,
      max_length: 512,
    });
    const full = Array.isArray(fullOutput) ? fullOutput[0] : fullOutput;
    if (q8.verdict === String(full.label).toLowerCase()) ++agreements;
  }
  console.log(
    `q8 vs full model: ${(agreements / cases.length * 100).toFixed(1)}% ` +
    `agreement (${agreements}/${cases.length})`
  );
}

async function main() {
  const messages = readCases(
    path.join(root, "tests", "data", "messages_labelled.txt"),
    "|"
  );
  const urls = readCases(
    path.join(root, "proto", "urls_labelled.txt"),
    " "
  );

  const emails = readEmailCases(path.join(root, "tests", "data", "emails"));

  console.log("THREATIFY AI evaluation");
  console.log(`Messages=${messages.length}, URLs=${urls.length}, Emails=${emails.length}`);

  const messageRules = await evaluate(messages, "message", "off");
  const messageLocal = await evaluate(messages, "message", "local");
  const messageGemini = await evaluate(messages, "message", "auto");
  printMetrics("Messages rules only", messageRules);
  printMetrics("Messages rules+local", messageLocal);
  printMetrics("Messages rules+Gemini", messageGemini);

  const urlRules = await evaluate(urls, "url", "off");
  const urlLocal = await evaluate(urls, "url", "local");
  const urlGemini = await evaluate(urls, "url", "auto");
  printMetrics("URLs rules only", urlRules);
  printMetrics("URLs rules+local", urlLocal);
  printMetrics("URLs rules+Gemini", urlGemini);

  const emailRules = await evaluate(emails, "email", "off");
  const emailLocal = await evaluate(emails, "email", "local");
  const emailGemini = await evaluate(emails, "email", "auto");
  printMetrics("Emails rules only", emailRules);
  printMetrics("Emails rules+local", emailLocal);
  printMetrics("Emails rules+Gemini", emailGemini);

  await compareQuantizedAndFull(messages);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
