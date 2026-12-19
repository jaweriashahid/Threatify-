const moduleConfig = {
  url: {
    label: "URL to analyze",
    hint: "Enter a complete URL or a host name.",
    placeholder: "https://paypa1.com/login",
    button: "Analyze URL",
  },
  message: {
    label: "Message to analyze",
    hint: "Paste a message. Links inside it are analyzed automatically.",
    placeholder: "Urgent: verify your account at https://fiverr-orders-payment.pro",
    button: "Analyze message",
  },
  login: {
    label: "Login events",
    hint: "One event per line: HH:MM S or HH:MM F.",
    placeholder: "00:00 F\n00:01 F\n00:02 F\n00:03 F\n00:04 F",
    button: "Analyze login events",
  },
  usb: {
    label: "USB folder path",
    hint: "Enter an absolute local folder path.",
    placeholder: "D:\\\\USB",
    button: "Analyze folder",
  },
};

let activeModule = "url";
const tabs = document.querySelectorAll(".tab");
const form = document.querySelector("#analysisForm");
const input = document.querySelector("#input");
const inputLabel = document.querySelector("#inputLabel");
const inputHint = document.querySelector("#inputHint");
const submitButton = document.querySelector("#submitButton");
const resultPanel = document.querySelector("#resultPanel");
const serverStatus = document.querySelector("#serverStatus");
const privacyNotice = document.querySelector("#privacyNotice");

function selectModule(moduleName) {
  activeModule = moduleName;
  const config = moduleConfig[moduleName];
  tabs.forEach((tab) => tab.classList.toggle("active", tab.dataset.module === moduleName));
  inputLabel.textContent = config.label;
  inputHint.textContent = config.hint;
  input.placeholder = config.placeholder;
  submitButton.textContent = config.button;
  privacyNotice.hidden = moduleName !== "message";
  input.focus();
}

tabs.forEach((tab) => {
  tab.addEventListener("click", () => selectModule(tab.dataset.module));
});

function renderResult(result) {
  if (!result.succeeded) {
    resultPanel.innerHTML = `<p class="error">${escapeHtml(result.errorMessage || "Analysis failed")}</p>`;
    return;
  }
  const indicators = result.indicators.length
    ? `<ul class="indicators">${result.indicators
        .map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : "<p>No rule-based indicator was triggered.</p>";
  const aiSource = result.aiSource || "none";
  const aiLabel = aiSource === "gemini"
    ? "AI (Gemini)"
    : aiSource === "local"
      ? "AI (local model)"
      : "AI (not used)";
  const fallback = result.fallbackReason
    ? `<p class="fallback">${escapeHtml(result.fallbackReason)}</p>`
    : "";
  const aiDetails = aiSource === "none"
    ? `<p>Rules only${result.fallbackReason
        ? ` — ${escapeHtml(result.fallbackReason)}`
        : ""}</p>`
    : `<p>${aiLabel}: ${escapeHtml(result.verdict)}, ${result.confidence}%</p>
       ${fallback}`;
  const reasons = result.reasons && result.reasons.length
    ? `<ul class="ai-reasons">${result.reasons
        .map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`
    : "";
  resultPanel.innerHTML = `
    <div class="result-head">
      <div>
        <span class="risk">${escapeHtml(result.riskLevel)}</span>
        <p>Rules: ${escapeHtml(result.ruleRisk || result.riskLevel)}
          (${result.ruleScore ?? result.score})</p>
        ${aiDetails}
        ${reasons}
      </div>
      <div class="score">${result.score}</div>
    </div>
    ${indicators}`;
}

function escapeHtml(value) {
  const element = document.createElement("div");
  element.textContent = value;
  return element.innerHTML;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  submitButton.disabled = true;
  resultPanel.innerHTML = "<p class=\"empty\">Analyzing locally...</p>";
  try {
    const response = await fetch(`/api/analyze/${activeModule}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input: input.value }),
    });
    const result = await response.json();
    renderResult(result);
  } catch (error) {
    resultPanel.innerHTML = `<p class="error">${escapeHtml(error.message)}</p>`;
  } finally {
    submitButton.disabled = false;
  }
});

fetch("/api/health")
  .then((response) => response.json())
  .then((health) => {
    serverStatus.textContent = health.ok
      ? `Local API online · Gemini ${health.gemini} · local ${health.local}`
      : "Local API unavailable";
    serverStatus.classList.add(health.ok ? "online" : "offline");
  })
  .catch(() => {
    serverStatus.textContent = "Local API unavailable";
    serverStatus.classList.add("offline");
  });
