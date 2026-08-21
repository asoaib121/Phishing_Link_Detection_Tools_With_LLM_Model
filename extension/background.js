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

chrome.tabs.onUpdated.addListener(async (_tabId, info, tab) => {
  if (info.status !== "complete" || !tab.url || !tab.url.startsWith("http")) return;
  try {
    const apiBase = await getApiBase();
    const response = await fetch(`${apiBase}/scan-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url }),
    });
    if (!response.ok) return;
    const data = await response.json();
    if (data.score >= 75) {
      chrome.action.setBadgeText({ text: "RISK", tabId: tab.id });
      chrome.action.setBadgeBackgroundColor({ color: "#d93025", tabId: tab.id });
      chrome.action.setTitle({
        tabId: tab.id,
        title: `Phishing warning: ${data.score}% risk`,
      });
    } else {
      chrome.action.setBadgeText({ text: "", tabId: tab.id });
      chrome.action.setTitle({ tabId: tab.id, title: "AI Phishing Shield" });
    }
  } catch (_e) {
    // ignore when backend is unavailable
  }
});
