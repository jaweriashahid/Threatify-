const path = require("path");
const { pipeline, env } = require("@huggingface/transformers");

const root = path.resolve(__dirname, "..");
// The packaged desktop app keeps models outside the asar archive.
env.localModelPath = process.env.THREATIFY_MODELS_DIR || path.join(root, "models");
env.allowRemoteModels = false;
env.allowLocalModels = true;

let classifierPromise;
let available = false;
let status = "loading";
let loggedFailure = false;

function loadClassifier() {
  if (!classifierPromise) {
    classifierPromise = pipeline(
      "text-classification",
      "bert-small-phishing",
      { dtype: "q8" }
    ).then((classifier) => {
      available = true;
      status = "ready";
      return classifier;
    }).catch((error) => {
      available = false;
      status = "failed";
      if (!loggedFailure) {
        console.error("Local classifier unavailable:", error.message);
        loggedFailure = true;
      }
      throw error;
    });
  }
  return classifierPromise;
}

function startLocalClassifier() {
  loadClassifier().catch(() => {});
}

function isLocalClassifierAvailable() {
  return available;
}

function localClassifierStatus() {
  return status;
}

async function classify(text) {
  const classifier = await loadClassifier();
  const output = await classifier(text, {
    truncation: true,
    max_length: 512,
  });
  const result = Array.isArray(output) ? output[0] : output;
  const label = String(result.label || "").toLowerCase();
  const confidence = Math.round(Number(result.score || 0) * 100);
  if (label !== "phishing" && label !== "safe") {
    throw new Error("Local classifier returned an unknown label");
  }
  return {
    verdict: label,
    confidence: Math.max(0, Math.min(100, confidence)),
  };
}

module.exports = {
  classify,
  isLocalClassifierAvailable,
  localClassifierStatus,
  startLocalClassifier,
};
