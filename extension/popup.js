const DEFAULT_API_BASE = "https://cyber-shield-llm-phishing-detector-md-rafi.vercel.app";

async function getApiBase() {
  return new Promise((resolve) => {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(["customApiBase"], (res) => {
        resolve(res.customApiBase || DEFAULT_API_BASE);
      });
    } else {
      resolve(DEFAULT_API_BASE);
    }
  });
}

const resultEl = document.getElementById("result");
const scanNowBtn = document.getElementById("scanNowBtn");

if (scanNowBtn) {
  scanNowBtn.addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url) {
      resultEl.textContent = "No active URL found.";
      return;
    }
    resultEl.textContent = "Scanning with CyberShield AI...";
    try {
      const apiBase = await getApiBase();
      const response = await fetch(`${apiBase}/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: tab.url }),
      });
      const data = await response.json();
      resultEl.textContent = `${data.prediction} | Risk ${data.score}% | Confidence ${data.confidence}%`;
    } catch (_e) {
      resultEl.textContent = "Backend offline or unreachable.";
    }
  });
}
