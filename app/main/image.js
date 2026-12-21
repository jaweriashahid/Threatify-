// Screenshot / QR check.
//  1. QR codes: decoded locally with jsQR; links go to the URL check.
//  2. Text in the picture: Gemini reads and judges it (image input); if
//     Gemini is unavailable, tesseract.js reads the text on this PC and
//     the message rules + local classifier judge it.
const fs = require("fs");
const path = require("path");
const { Worker } = require("worker_threads");
const { nativeImage } = require("electron");
const { getGeminiImageOpinion } = require("../../ai/gemini");
const { aiPoints, currentMode, fallbackMessage, getAiOpinion, riskForScore } = require("../../ai");
const checks = require("./checks");

let ocrWorker = null;
let modelsDir = "";
let cacheDir = "";
let engine = null;

function init(engineRef, models, dataDir) {
  engine = engineRef;
  modelsDir = models;
  cacheDir = path.join(dataDir, "ocr-cache");
}

// jsQR runs in a worker thread: on a 4K screenshot it takes over a second,
// which would freeze the window, the tray and the clipboard watcher. The
// worker gets jsQR's source as text, so this also works from app.asar.
const QR_WORKER = `
const { parentPort } = require("worker_threads");
const module = { exports: {} };
(function (module, exports) { ${"__JSQR__"} })(module, module.exports);
const jsQR = module.exports.default || module.exports;
parentPort.on("message", ({ id, attempts }) => {
  let text = "";
  for (const { data, width, height } of attempts) {
    // Windows bitmaps are BGRA; jsQR wants RGBA (swapped here, off the main thread)
    const pixels = new Uint8ClampedArray(data);
    for (let i = 0; i < pixels.length; i += 4) {
      const blue = pixels[i];
      pixels[i] = pixels[i + 2];
      pixels[i + 2] = blue;
    }
    const code = jsQR(pixels, width, height, { inversionAttempts: "attemptBoth" });
    if (code && code.data) { text = code.data; break; }
  }
  parentPort.postMessage({ id, text });
});`;

let qrWorker = null;
let qrNextId = 1;
const qrWaiting = new Map();

function startQrWorker() {
  const source = fs.readFileSync(require.resolve("jsqr/dist/jsQR.js"), "utf8");
  qrWorker = new Worker(QR_WORKER.replace("__JSQR__", () => source), { eval: true });
  qrWorker.on("message", ({ id, text }) => {
    const waiting = qrWaiting.get(id);
    qrWaiting.delete(id);
    if (waiting) waiting.resolve(text);
  });
  qrWorker.on("error", (error) => {
    for (const waiting of qrWaiting.values()) waiting.reject(error);
    qrWaiting.clear();
    qrWorker = null;
  });
  qrWorker.unref();
}

// Sizes tried, largest first, all at most 2000 px wide: a QR code is
// still readable there, and an 8K image would only cost time. A tall image
// (a full-page screenshot) is cut into overlapping strips instead of being
// shrunk, so a QR code in it keeps its size. The main thread only crops,
// resizes and copies pixels, yielding between strips; the colour swap and
// jsQR run in the worker.
const QR_MAX_WIDTH = 2000;
const QR_STRIP = 2000;          // strip height after scaling
const QR_OVERLAP = 300;
const QR_MAX_STRIPS = 24;       // about 41,000 px of a 2000 px wide page

// How many source pixels from the top the strips cover.
function qrCoveredHeight(width, height) {
  const scale = Math.min(1, QR_MAX_WIDTH / width);
  if (Math.round(height * scale) <= QR_STRIP * 1.5) return height;
  return Math.min(height, Math.round(((QR_MAX_STRIPS - 1) * (QR_STRIP - QR_OVERLAP) + QR_STRIP) / scale));
}

function bitmapOf(image) {
  const { width, height } = image.getSize();
  const bgra = image.toBitmap();
  return { data: bgra.buffer.slice(bgra.byteOffset, bgra.byteOffset + bgra.byteLength), width, height };
}

const yieldToEvents = () => new Promise((resolve) => setImmediate(resolve));

async function decodeQr(image) {
  const { width, height } = image.getSize();
  if (!width || !height) return "";
  const scale = Math.min(1, QR_MAX_WIDTH / width);
  const scaledHeight = Math.round(height * scale);
  const attempts = [];

  if (scaledHeight <= QR_STRIP * 1.5) {
    // "good" scaling is about twice as fast as the default "best" and
    // keeps QR codes readable; the smaller tries are made from the first one
    if (width > QR_MAX_WIDTH) {
      const first = image.resize({ width: QR_MAX_WIDTH, quality: "good" });
      attempts.push(bitmapOf(first));
      await yieldToEvents();
      attempts.push(bitmapOf(first.resize({ width: 1200, quality: "good" })));
    } else {
      attempts.push(bitmapOf(image));
      await yieldToEvents();
      if (width < 500) attempts.push(bitmapOf(image.resize({ width: width * 2, quality: "good" })));
      if (width > 800) attempts.push(bitmapOf(image.resize({ width: Math.round(width / 2), quality: "good" })));
    }
  } else {
    const step = (QR_STRIP - QR_OVERLAP) / scale;      // in source pixels
    const stripHeight = Math.round(QR_STRIP / scale);
    for (let top = 0, n = 0; top < height && n < QR_MAX_STRIPS; top += step, n++) {
      const y = Math.round(top);
      const piece = image.crop({ x: 0, y, width, height: Math.min(stripHeight, height - y) });
      attempts.push(bitmapOf(scale < 1 ? piece.resize({ width: QR_MAX_WIDTH, quality: "good" }) : piece));
      await yieldToEvents();
      if (y + stripHeight >= height) break;
    }
  }

  if (!qrWorker) startQrWorker();
  const id = qrNextId++;
  return new Promise((resolve, reject) => {
    qrWaiting.set(id, { resolve, reject });
    qrWorker.postMessage({ id, attempts }, attempts.map((item) => item.data));
  });
}

async function ocr(buffer) {
  if (!ocrWorker) {
    const { createWorker } = require("tesseract.js");
    ocrWorker = await createWorker("eng", 1, {
      langPath: path.join(modelsDir, "tessdata"),
      cachePath: cacheDir,
      cacheMethod: "none",
      gzip: false,
    });
  }
  const { data } = await ocrWorker.recognize(buffer);
  return String(data.text || "").trim();
}

function looksLikeUrl(text) {
  return /^(https?:\/\/|www\.)\S+$/i.test(text.trim()) ||
    /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(text.trim());
}

async function analyzeImage(bytes, mimeType, options = {}) {
  const buffer = Buffer.from(bytes);
  const image = nativeImage.createFromBuffer(buffer);
  if (image.isEmpty()) return { succeeded: false, errorMessage: "Not a PNG or JPEG image" };
  const mode = options.mode || currentMode();
  const indicators = [];
  let qrScore = 0;
  let qrText = "";

  // 1. QR code
  qrText = await decodeQr(image).catch(() => "");
  {
    const { width, height } = image.getSize();
    const covered = width && height ? qrCoveredHeight(width, height) : 0;
    if (!qrText && covered && covered < height) {
      indicators.push(`only the top ${covered.toLocaleString("en-US")} of ${height.toLocaleString("en-US")} pixels were searched for a QR code`);
    }
  }
  if (qrText) {
    if (looksLikeUrl(qrText)) {
      const url = await checks.analyzeText("url", qrText, { save: false, mode: "off", private: options.private });
      if (url.succeeded) {
        qrScore = url.ruleScore;
        indicators.push(`QR code opens ${qrText.slice(0, 120)}`);
        for (const item of url.indicators) indicators.push(`QR link: ${item}`);
      }
    } else {
      indicators.push(`QR code contains text: ${qrText.slice(0, 120)}`);
      // text with a link inside ("Verify: https://...") is checked as a message
      const message = await checks.analyzeText("message", qrText, { save: false, mode: "off", private: options.private });
      if (message.succeeded && message.ruleScore > 0) {
        qrScore = message.ruleScore;
        for (const item of message.indicators) indicators.push(`QR text: ${item}`);
      }
    }
  }

  // 2. Text in the picture
  let text = "";
  let ai = { aiSource: "none", verdict: "not-run", confidence: 0, reasons: [], fallbackReason: "" };
  let textRuleScore = 0;
  let geminiError = null;

  if (mode === "auto") {
    try {
      const png = image.getSize().width > 2000 ? image.resize({ width: 2000 }) : image;
      const data = png.toPNG();
      if (data.length > 4 * 1024 * 1024) throw Object.assign(new Error("image too large"), { code: "request-error" });
      const opinion = await getGeminiImageOpinion(data.toString("base64"), "image/png");
      text = opinion.extractedText;
      ai = { aiSource: "gemini", verdict: opinion.verdict, confidence: opinion.confidence,
        reasons: opinion.reasons, fallbackReason: "" };
      for (const link of opinion.urls) if (!text.includes(link)) text += `\n${link}`;
    } catch (error) {
      geminiError = error;
    }
  }

  if (!text) {
    try {
      text = await ocr(buffer);
    } catch (error) {
      indicators.push(`could not read text: ${error.message}`);
    }
  }

  if (text.trim()) {
    const rule = await checks.analyzeText("message", text, { save: false, mode: "off", private: options.private });
    if (rule.succeeded) {
      textRuleScore = rule.ruleScore;
      for (const item of rule.indicators) indicators.push(`text: ${item}`);
    }
    if (ai.aiSource !== "gemini" && mode !== "off") {
      const local = await getAiOpinion("message", text, { score: textRuleScore, indicators: [] }, { mode: "local" });
      ai = { ...local, fallbackReason: geminiError ? fallbackMessage(geminiError) : local.fallbackReason };
    }
  }

  const ruleScore = Math.max(qrScore, textRuleScore);
  const points = ai.aiSource === "none" ? 0 : aiPoints(ai.verdict, ai.confidence);
  const score = ruleScore + points;
  const result = {
    succeeded: true,
    module: "image",
    source: options.source || (qrText ? "qr" : "screenshot"),
    title: (qrText ? `QR: ${qrText}` : text.replace(/\s+/g, " ").trim()).slice(0, 300) || "(image without text)",
    extractedText: text.slice(0, 2000),
    qrText,
    indicators,
    ruleScore,
    ruleRisk: riskForScore(ruleScore),
    aiSource: ai.aiSource,
    verdict: ai.verdict,
    confidence: ai.confidence,
    reasons: ai.reasons || [],
    fallbackReason: ai.fallbackReason || "",
    score,
    riskLevel: riskForScore(score),
  };
  if (options.save !== false) result.record = checks.saveReport(result);
  return result;
}

async function shutdown() {
  if (ocrWorker) await ocrWorker.terminate().catch(() => {});
  ocrWorker = null;
  if (qrWorker) await qrWorker.terminate().catch(() => {});
  qrWorker = null;
}

module.exports = { analyzeImage, decodeQr, init, shutdown };
