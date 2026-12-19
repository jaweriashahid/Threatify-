// Screenshot / QR check.
//  1. QR codes: decoded locally with jsQR; links go to the URL check.
//  2. Text in the picture: Gemini reads and judges it (image input); if
//     Gemini is unavailable, tesseract.js reads the text on this PC and
//     the message rules + local classifier judge it.
const path = require("path");
const { nativeImage } = require("electron");
const jsQR = require("jsqr");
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

function rgbaFrom(image) {
  const { width, height } = image.getSize();
  const bgra = image.toBitmap();          // Windows bitmaps are BGRA
  const rgba = new Uint8ClampedArray(bgra.length);
  for (let i = 0; i < bgra.length; i += 4) {
    rgba[i] = bgra[i + 2];
    rgba[i + 1] = bgra[i + 1];
    rgba[i + 2] = bgra[i];
    rgba[i + 3] = bgra[i + 3];
  }
  return { data: rgba, width, height };
}

function decodeQr(image) {
  const { width } = image.getSize();
  const attempts = [image];
  if (width > 1600) attempts.push(image.resize({ width: 1200 }));
  if (width < 500) attempts.push(image.resize({ width: width * 2 }));
  if (width > 800) attempts.push(image.resize({ width: Math.round(width / 2) }));
  for (const candidate of attempts) {
    const { data, width: w, height: h } = rgbaFrom(candidate);
    const code = jsQR(data, w, h, { inversionAttempts: "attemptBoth" });
    if (code && code.data) return code.data;
  }
  return "";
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
  qrText = decodeQr(image);
  if (qrText) {
    if (looksLikeUrl(qrText)) {
      const url = await checks.analyzeText("url", qrText, { save: false, mode: "off" });
      if (url.succeeded) {
        qrScore = url.ruleScore;
        indicators.push(`QR code opens ${qrText.slice(0, 120)}`);
        for (const item of url.indicators) indicators.push(`QR link: ${item}`);
      }
    } else {
      indicators.push(`QR code contains text: ${qrText.slice(0, 120)}`);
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
    const rule = await checks.analyzeText("message", text, { save: false, mode: "off" });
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
}

module.exports = { analyzeImage, decodeQr, init, shutdown };
