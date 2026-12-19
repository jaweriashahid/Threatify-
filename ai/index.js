const { classify } = require("./classifier");
const { getGeminiOpinion, apiKey } = require("./gemini");

function riskForScore(score) {
  if (score >= 7) return "High";
  if (score >= 4) return "Medium";
  if (score >= 1) return "Low";
  return "Clean";
}

function aiPoints(verdict, confidence) {
  if (verdict === "safe") return 0;
  if (verdict === "phishing" && confidence >= 80) return 4;
  return 2;
}

function fallbackMessage(error) {
  if (!error) return "";
  if (error.code === "missing-key") return "Gemini API key unavailable";
  if (error.code === "rate-limit") return "Gemini limit reached";
  if (error.code === "timeout") return "Gemini timed out";
  if (error.code === "invalid-json") return "Gemini returned an invalid response";
  return "Gemini request failed";
}

async function getAiOpinion(moduleName, text, ruleResult) {
  const mode = process.env.THREATIFY_AI || "auto";
  const ruleScore = Number(ruleResult.score) || 0;
  const ruleRisk = ruleResult.riskLevel || riskForScore(ruleScore);

  if (mode === "off") {
    return {
      aiSource: "none",
      verdict: "not-run",
      confidence: 0,
      reasons: [],
      tactics: [],
      fallbackReason: "",
      ruleScore,
      ruleRisk,
      score: ruleScore,
      riskLevel: ruleRisk,
    };
  }

  let geminiError;
  if (mode === "auto" && apiKey()) {
    try {
      const opinion = await getGeminiOpinion(
        moduleName,
        text,
        ruleResult.indicators || []
      );
      const points = aiPoints(opinion.verdict, opinion.confidence);
      const score = ruleScore + points;
      return {
        aiSource: "gemini",
        verdict: opinion.verdict,
        confidence: opinion.confidence,
        reasons: opinion.reasons,
        tactics: opinion.tactics,
        fallbackReason: "",
        ruleScore,
        ruleRisk,
        score,
        riskLevel: riskForScore(score),
      };
    } catch (error) {
      geminiError = error;
    }
  } else if (mode === "auto") {
    geminiError = new Error("Gemini API key unavailable");
    geminiError.code = "missing-key";
  }

  try {
    const local = await classify(text);
    const points = aiPoints(local.verdict, local.confidence);
    const score = ruleScore + points;
    return {
      aiSource: "local",
      verdict: local.verdict,
      confidence: local.confidence,
      reasons: ["Local phishing classifier result"],
      tactics: [],
      fallbackReason: geminiError
        ? fallbackMessage(geminiError)
        : "",
      ruleScore,
      ruleRisk,
      score,
      riskLevel: riskForScore(score),
    };
  } catch (error) {
    return {
      aiSource: "none",
      verdict: "unavailable",
      confidence: 0,
      reasons: [],
      tactics: [],
      fallbackReason: geminiError
        ? fallbackMessage(geminiError) + "; local model unavailable"
        : "Local model unavailable",
      ruleScore,
      ruleRisk,
      score: ruleScore,
      riskLevel: ruleRisk,
    };
  }
}

function aiHealth() {
  return {
    gemini: apiKey() ? "ready" : "no key",
    mode: process.env.THREATIFY_AI || "auto",
  };
}

module.exports = {
  aiHealth,
  getAiOpinion,
  riskForScore,
};
