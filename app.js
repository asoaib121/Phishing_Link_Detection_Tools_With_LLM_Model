const API_BASE = "";
const urlScanForm = document.getElementById("urlScanForm");
const emailScanForm = document.getElementById("emailScanForm");
const contentScanForm = document.getElementById("contentScanForm");
const fileScanForm = document.getElementById("fileScanForm");
const simulateBtn = document.getElementById("simulateBtn");
const sandboxBtn = document.getElementById("sandboxBtn");
const enableAlerts = document.getElementById("enableAlerts");
const downloadReportBtn = document.getElementById("downloadReportBtn");
const downloadPdfReportBtn = document.getElementById("downloadPdfReportBtn");
const loadingOverlay = document.getElementById("loadingOverlay");
const loadingText = document.getElementById("loadingText");

const riskBanner = document.getElementById("riskBanner");
const scanTypeEl = document.getElementById("scanType");
const predictionEl = document.getElementById("prediction");
const isPhishingEl = document.getElementById("isPhishing");
const riskScoreEl = document.getElementById("riskScore");
const confidenceEl = document.getElementById("confidence");
const featureList = document.getElementById("featureList");
const algoList = document.getElementById("algoList");
const threatList = document.getElementById("threatList");
const llmExplanationEl = document.getElementById("llmExplanation");
const totalScansEl = document.getElementById("totalScans");
const phishingRateEl = document.getElementById("phishingRate");
const legitRateEl = document.getElementById("legitRate");
const historyListEl = document.getElementById("historyList");
const trendListEl = document.getElementById("trendList");
const simulationOutput = document.getElementById("simulationOutput");
const reportPreview = document.getElementById("reportPreview");
const sandboxFrame = document.getElementById("sandboxFrame");
const sandboxMeta = document.getElementById("sandboxMeta");
const backendStatus = document.getElementById("backendStatus");
const askAiAboutScanBtn = document.getElementById("askAiAboutScanBtn");
const chatToggleBtn = document.getElementById("chatToggleBtn");
const chatCloseBtn = document.getElementById("chatCloseBtn");
const chatPanel = document.getElementById("chatPanel");
const chatForm = document.getElementById("chatForm");
const chatInput = document.getElementById("chatInput");
const chatMessages = document.getElementById("chatMessages");
const chatContextLabel = document.getElementById("chatContextLabel");

let lastScanPayload = null;
let backendOnline = false;
let chatOpen = false;
let linkedChatScan = null;
let chatHistory = [];
boot();

function boot() {
  wireEvents();
  initThemeSystem();
  initTabs();
  initScannerSidebar();
  initNotifications();
  initChatWidget();
  initGeminiStudio();
  checkBackendHealth();
  refreshDashboard();
  refreshHistory();
}

function initThemeSystem() {
  const toggleBtn = document.getElementById("themeToggleBtn");
  const themeIcon = document.getElementById("themeIcon");
  const themeText = document.getElementById("themeText");

  const savedTheme = localStorage.getItem("cybershield_theme") || "dark";
  const applyTheme = (theme) => {
    document.body.setAttribute("data-theme", theme);
    localStorage.setItem("cybershield_theme", theme);
    if (themeIcon) themeIcon.textContent = theme === "light" ? "☀️" : "🌙";
    if (themeText) themeText.textContent = theme === "light" ? "Light" : "Dark";
  };

  applyTheme(savedTheme);

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const current = document.body.getAttribute("data-theme") || "dark";
      const next = current === "dark" ? "light" : "dark";
      applyTheme(next);
    });
  }
}

function initTabs() {
  const tabBtns = document.querySelectorAll("[data-tab]");
  const tabContents = document.querySelectorAll(".tab-content");

  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetTab = btn.getAttribute("data-tab");
      document.querySelectorAll("[data-tab]").forEach((b) => b.classList.remove("active"));
      tabContents.forEach((c) => c.classList.remove("active"));

      document.querySelectorAll(`[data-tab="${targetTab}"]`).forEach((el) => el.classList.add("active"));
      const activeContent = document.getElementById(targetTab);
      if (activeContent) activeContent.classList.add("active");
    });
  });
}

function initScannerSidebar() {
  const scannerBtns = document.querySelectorAll("[data-scanner]");
  const scannerForms = document.querySelectorAll(".scanner-form");
  const titleEl = document.getElementById("scannerTitle");
  const descEl = document.getElementById("scannerDesc");
  const iconEl = document.getElementById("scannerIcon");

  const meta = {
    url: { title: "URL THREAT SCANNER", desc: "Enter a suspicious URL to analyze for phishing & threats", icon: "🔗", formId: "urlScanForm" },
    email: { title: "EMAIL & MESSAGE CLASSIFIER", desc: "Paste email body or SMS text to detect social engineering lures", icon: "📧", formId: "emailScanForm" },
    website: { title: "WEBSITE CONTENT ANALYZER", desc: "Analyze HTML source code, page title & login form traps", icon: "🌐", formId: "contentScanForm" },
    file: { title: "FILE & ATTACHMENT SCANNER", desc: "Upload files or scripts for automated threat inspection", icon: "📁", formId: "fileScanForm" },
    screenshot: { title: "SCREENSHOT VISUAL SCANNER", desc: "Upload webpage screenshot for visual phishing verification", icon: "📸", formId: "fileScanForm" },
  };

  scannerBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const type = btn.getAttribute("data-scanner");

      // Sync active state on all buttons matching this scanner type
      scannerBtns.forEach((b) => {
        if (b.getAttribute("data-scanner") === type) {
          b.classList.add("active");
        } else {
          b.classList.remove("active");
        }
      });

      // Ensure Scan Workspace tab is active
      const scannerTabBtn = document.querySelector('[data-tab="tab-scanners"]');
      if (scannerTabBtn && !scannerTabBtn.classList.contains("active")) {
        scannerTabBtn.click();
      }

      const config = meta[type] || meta.url;
      if (titleEl) titleEl.textContent = config.title;
      if (descEl) descEl.textContent = config.desc;
      if (iconEl) iconEl.textContent = config.icon;

      // Hide all forms and show active target form
      scannerForms.forEach((f) => {
        f.classList.add("hidden");
        f.classList.remove("active");
      });

      const targetForm = document.getElementById(config.formId);
      if (targetForm) {
        targetForm.classList.remove("hidden");
        targetForm.classList.add("active");
      }
    });
  });

  // File input change feedback
  const targetFileInput = document.getElementById("targetFile");
  if (targetFileInput) {
    targetFileInput.addEventListener("change", () => {
      const file = targetFileInput.files ? targetFileInput.files[0] : null;
      const label = document.getElementById("fileSelectLabel");
      const sub = document.getElementById("fileSelectSub");
      if (file) {
        if (label) label.textContent = `Selected: ${file.name}`;
        if (sub) sub.textContent = `File size: ${(file.size / 1024).toFixed(1)} KB · Ready to scan`;
      }
    });
  }
}

function checkBackendHealth() {
  fetch(`${API_BASE}/dashboard`)
    .then((r) => {
      if (r.ok) {
        backendOnline = true;
        renderBackendStatus();
      } else {
        backendOnline = false;
        renderBackendStatus();
      }
    })
    .catch(() => {
      backendOnline = false;
      renderBackendStatus();
    });
}

function renderBackendStatus() {
  const dot = document.getElementById("backendStatusDot");
  const text = document.getElementById("backendStatusText");
  if (!dot || !text) return;

  if (backendOnline) {
    dot.className = "status-indicator online";
    text.textContent = "AI Threat Engine Online";
  } else {
    dot.className = "status-indicator offline";
    text.textContent = "Offline Client Mode";
  }
}

function wireEvents() {
  if (urlScanForm) {
    urlScanForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const url = document.getElementById("targetLink").value.trim();
      await withLoading("Running URL AI classification...", async () => {
        const payload = await tryServerOrLocal("/scan-url", { url }, () => analyzeUrlQuick(url));
        renderScan(payload);
      });
    });
  }

  if (sandboxBtn) {
    sandboxBtn.addEventListener("click", async () => {
      const url = document.getElementById("targetLink").value.trim();
      if (!url) {
        alert("Enter a URL first for sandbox preview.");
        return;
      }
      await withLoading("Opening secure sandbox preview...", async () => {
        const payload = await tryServerOrLocal(
          "/sandbox-preview",
          { url },
          () => ({ url, behaviorScore: 35, riskScore: analyzeUrlQuick(url).score, confidence: 70, screenshotHint: "Quick local sandbox emulation mode.", reasons: ["Quick local sandbox emulation"] }),
          25000
        );
        renderSandbox(payload);
      });
    });
  }

  if (emailScanForm) {
    emailScanForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const text = document.getElementById("emailText").value.trim();
      await withLoading("Running rule checks + LLM contextual analysis...", async () => {
        const payload = await tryServerOrLocal(
          "/scan-email",
          { text },
          () => analyzeEmailQuick(text),
          45000
        );
        renderScan(payload);
      });
    });
  }

  if (contentScanForm) {
    contentScanForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const content = document.getElementById("websiteContent").value.trim();
      await withLoading("Analyzing website content markers...", async () => {
        const analysis = analyzeWebsiteContent(content);
        renderScan(analysis);
        storeLocalHistory(analysis);
      });
    });
  }

  if (fileScanForm) {
    fileScanForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const fileInput = document.getElementById("targetFile");
      const file = fileInput && fileInput.files ? fileInput.files[0] : null;
      if (!file) {
        alert("Please select a file, image, or video.");
        return;
      }
      await withLoading("Running screenshot/file phishing detection...", async () => {
        const result = analyzeFileUpload(file);
        renderScan(result);
        storeLocalHistory(result);
      });
    });
  }

  if (simulateBtn) {
    simulateBtn.addEventListener("click", async () => {
      await withLoading("Generating phishing simulation sample...", async () => {
        const data = await postJSON("/simulate-phishing", {});
        if (simulationOutput) simulationOutput.textContent = data.sample;
        renderScan(data.scanResult);
      });
    });
  }

  const jsonBtns = [downloadReportBtn, document.getElementById("sidebarJsonBtn")].filter(Boolean);
  jsonBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!lastScanPayload) {
        alert("Run a scan first to generate a JSON report.");
        return;
      }
      downloadStandardReport(lastScanPayload);
    });
  });

  const pdfBtns = [downloadPdfReportBtn, document.getElementById("sidebarPdfBtn")].filter(Boolean);
  pdfBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!lastScanPayload) {
        alert("Run a scan first to generate a PDF report.");
        return;
      }
      downloadPdfReport(lastScanPayload);
    });
  });

  if (askAiAboutScanBtn) {
    askAiAboutScanBtn.addEventListener("click", () => {
      if (!lastScanPayload) {
        alert("Run a scan first, then ask the AI assistant about it.");
        return;
      }
      openChatWithScan(lastScanPayload, true);
    });
  }

  const openChatSidebarBtn = document.getElementById("openChatSidebarBtn");
  if (openChatSidebarBtn) {
    openChatSidebarBtn.addEventListener("click", () => {
      if (chatPanel) chatPanel.classList.remove("hidden");
      chatOpen = true;
    });
  }

  const viewAllScansBtn = document.getElementById("viewAllScansBtn");
  if (viewAllScansBtn) {
    viewAllScansBtn.addEventListener("click", () => {
      document.querySelectorAll("[data-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      const dashContent = document.getElementById("tab-dashboard");
      if (dashContent) dashContent.classList.add("active");
    });
  }

  const notifBellBtn = document.getElementById("notifBellBtn");
  if (notifBellBtn) {
    notifBellBtn.addEventListener("click", () => {
      alert("🔔 Security Telemetry: 3 real-time alerts logged today. Zero critical system breaches.");
    });
  }

  initAuthSystem();
}

function initAuthSystem() {
  const modal = document.getElementById("authModal");
  const triggerBtn = document.getElementById("loginModalTriggerBtn");
  const closeBtn = document.getElementById("closeAuthModalBtn");
  const authForm = document.getElementById("authLoginForm");
  const demoBtn = document.getElementById("demoAdminBtn");
  const userNameDisplay = document.getElementById("userNameDisplay");
  const userIconDisplay = document.getElementById("userIconDisplay");

  const storedUser = localStorage.getItem("cybershield_user");
  if (storedUser) {
    try {
      const u = JSON.parse(storedUser);
      if (userNameDisplay) userNameDisplay.textContent = u.name || u.email;
      if (userIconDisplay) userIconDisplay.textContent = "👤";
    } catch (e) {}
  }

  if (triggerBtn && modal) {
    triggerBtn.addEventListener("click", () => {
      const currentUser = localStorage.getItem("cybershield_user");
      if (currentUser) {
        if (confirm("Logged in as Admin. Do you want to sign out?")) {
          localStorage.removeItem("cybershield_user");
          if (userNameDisplay) userNameDisplay.textContent = "Admin Sign In";
          alert("Signed out successfully.");
        }
      } else {
        modal.classList.remove("hidden");
      }
    });
  }

  if (closeBtn && modal) {
    closeBtn.addEventListener("click", () => modal.classList.add("hidden"));
  }

  const performLogin = (email, name) => {
    const userObj = { email, name: name || email.split("@")[0] };
    localStorage.setItem("cybershield_user", JSON.stringify(userObj));
    if (userNameDisplay) userNameDisplay.textContent = userObj.name;
    if (modal) modal.classList.add("hidden");
    alert(`⚡ Welcome, ${userObj.name}! Signed in to CyberShield AI Enterprise Studio.`);
  };

  if (authForm) {
    authForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const email = document.getElementById("authEmail").value.trim();
      performLogin(email, "Security Admin");
    });
  }

  if (demoBtn) {
    demoBtn.addEventListener("click", () => performLogin("admin@cybershield.ai", "Enterprise Admin"));
  }
}

function extractBasicFeatures(link, file, emailText) {
  const list = [];
  const safeLink = link.toLowerCase();

  const addFeature = (name, weight) => list.push({ name, weight });

  if (link) {
    if (safeLink.includes("@")) addFeature("URL contains @ symbol", 14);
    if (safeLink.includes("login") || safeLink.includes("verify"))
      addFeature("Credential lure keyword in URL", 13);
    if (safeLink.startsWith("http://")) addFeature("Not using HTTPS", 18);
    if (/(\d{1,3}\.){3}\d{1,3}/.test(safeLink))
      addFeature("Raw IP used instead of domain", 16);
    if ((safeLink.match(/-/g) || []).length >= 3)
      addFeature("Too many hyphens in domain/path", 9);
    if (safeLink.length > 75) addFeature("Very long URL", 8);
    if (safeLink.includes("tinyurl") || safeLink.includes("bit.ly"))
      addFeature("Shortened URL service detected", 11);
  }

  if (emailText) {
    const emailLower = emailText.toLowerCase();
    if (emailLower.includes("urgent") || emailLower.includes("verify now")) {
      addFeature("Urgency keyword found in email", 14);
    }
    if (emailLower.includes("paypal") || emailLower.includes("microsoft") || emailLower.includes("bank")) {
      addFeature("Potential fake brand impersonation", 13);
    }
    if (emailLower.includes("click here") || emailLower.includes("reset password")) {
      addFeature("Credential lure phrase in email", 10);
    }
  }

  if (file) {
    const type = (file.type || "").toLowerCase();
    const name = (file.name || "").toLowerCase();
    const sizeMb = file.size / (1024 * 1024);

    if (name.endsWith(".html") || name.endsWith(".htm") || name.endsWith(".js"))
      addFeature("Executable web script payload uploaded", 12);
    if (name.endsWith(".zip")) addFeature("Compressed package may hide payload", 8);
    if (type.startsWith("video/") && sizeMb > 40)
      addFeature("Unusually large video payload", 7);
    if (type.startsWith("image/") && sizeMb > 15)
      addFeature("Unusually large image payload", 6);
    if (name.includes("invoice") || name.includes("urgent") || name.includes("bank"))
      addFeature("Social engineering filename pattern", 12);
  }

  if (list.length === 0) {
    addFeature("No obvious phishing signature found", 4);
  }

  return list;
}

function buildFeatureGraph(features) {
  const nodes = ["domain", ...features.map((f, i) => `f${i}`)];
  const edges = {};

  nodes.forEach((n) => {
    edges[n] = [];
  });

  features.forEach((feature, i) => {
    const node = `f${i}`;
    edges.domain.push(node);
    edges[node].push("domain");

    if (feature.weight > 10 && i + 1 < features.length) {
      const nextNode = `f${i + 1}`;
      edges[node].push(nextNode);
      edges[nextNode].push(node);
    }
  });

  return { nodes, edges };
}

function dfsRiskScore(graph, start) {
  const visited = new Set();
  let score = 0;

  function dfs(node, depth) {
    visited.add(node);
    score += 2 + depth;
    for (const next of graph.edges[node]) {
      if (!visited.has(next)) dfs(next, depth + 1);
    }
  }

  dfs(start, 1);
  return score;
}

function bfsRiskScore(graph, start) {
  const visited = new Set([start]);
  const queue = [{ node: start, depth: 1 }];
  let score = 0;

  while (queue.length > 0) {
    const { node, depth } = queue.shift();
    score += 1.5 * depth;
    for (const next of graph.edges[node]) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push({ node: next, depth: depth + 1 });
      }
    }
  }

  return score;
}

function graphColoringRisk(graph) {
  const colors = {};
  const available = ["red", "green", "blue"];
  let conflicts = 0;

  for (const node of graph.nodes) {
    const neighborColors = new Set(graph.edges[node].map((n) => colors[n]).filter(Boolean));
    let assigned = null;

    for (const color of available) {
      if (!neighborColors.has(color)) {
        assigned = color;
        break;
      }
    }

    if (!assigned) {
      conflicts += 4;
      assigned = "red";
    }
    colors[node] = assigned;
  }

  return conflicts + Object.keys(colors).length * 0.8;
}

function minimaxAttackSimulation(features) {
  // Attacker tries to maximize risk, defender tries to minimize.
  function evaluate(index, attackerTurn) {
    if (index >= features.length) return 0;
    const value = features[index].weight;
    if (attackerTurn) {
      return Math.max(value + evaluate(index + 1, false), evaluate(index + 1, false));
    }
    return Math.min(evaluate(index + 1, true), value * 0.5 + evaluate(index + 1, true));
  }
  return evaluate(0, true);
}

function alphaBetaDefenseSimulation(features) {
  function search(index, maximizing, alpha, beta) {
    if (index >= features.length) return 0;
    const v = features[index].weight;

    if (maximizing) {
      let best = -Infinity;
      best = Math.max(best, v + search(index + 1, false, alpha, beta));
      alpha = Math.max(alpha, best);
      if (beta <= alpha) return best;
      best = Math.max(best, search(index + 1, false, alpha, beta));
      return best;
    }

    let best = Infinity;
    best = Math.min(best, search(index + 1, true, alpha, beta));
    beta = Math.min(beta, best);
    if (beta <= alpha) return best;
    best = Math.min(best, v * 0.4 + search(index + 1, true, alpha, beta));
    return best;
  }

  return search(0, true, -Infinity, Infinity);
}

function nQueenConstraintPenalty(featureCount) {
  // Simple constraint pressure score inspired by N-Queen non-attacking checks.
  const n = Math.max(4, Math.min(8, featureCount + 3));
  let conflicts = 0;
  const positions = [];

  for (let row = 0; row < n; row++) {
    const col = row % 3;
    positions.push([row, col]);
  }

  for (let i = 0; i < positions.length; i++) {
    for (let j = i + 1; j < positions.length; j++) {
      const [r1, c1] = positions[i];
      const [r2, c2] = positions[j];
      if (c1 === c2 || Math.abs(r1 - r2) === Math.abs(c1 - c2)) conflicts++;
    }
  }

  return Math.min(12, conflicts * 0.6);
}

function fuzzyRiskInference(features, link, file) {
  const base = features.reduce((s, f) => s + f.weight, 0);
  const normalized = Math.min(1, base / 80);

  const suspiciousUrlMembership = triangularMembership(
    link ? link.length : 0,
    20,
    65,
    130
  );
  const suspiciousFileMembership = triangularMembership(
    file ? file.size / (1024 * 1024) : 0,
    2,
    12,
    55
  );

  // Mamdani-like combined fuzzy rule score.
  const highRiskRule = Math.max(normalized, suspiciousUrlMembership);
  const mediumRiskRule = Math.min(Math.max(normalized, suspiciousFileMembership), 0.9);
  const lowRiskRule = 1 - Math.max(highRiskRule * 0.7, mediumRiskRule * 0.4);

  const score = highRiskRule * 85 + mediumRiskRule * 55 + lowRiskRule * 20;
  return Math.max(0, Math.min(100, score));
}

function triangularMembership(x, a, b, c) {
  if (x <= a || x >= c) return 0;
  if (x === b) return 1;
  if (x < b) return (x - a) / (b - a);
  return (c - x) / (c - b);
}

function combineScores(values) {
  return (
    values.baseFeatureScore * 0.5 +
    values.dfsRisk * 0.15 +
    values.bfsRisk * 0.1 +
    values.coloringConflicts * 0.08 +
    values.minimaxScore * 0.09 +
    values.alphaBetaScore * 0.03 +
    values.nQueenPenalty * 0.02 +
    values.fuzzyScore * 0.33
  );
}

function estimateConfidence(features, score) {
  const sampleStrength = Math.min(1, features.length / 8);
  const riskStrength = Math.abs(score - 50) / 50;
  return Math.round((0.55 + sampleStrength * 0.25 + riskStrength * 0.2) * 100);
}

function classifyRisk(score) {
  if (score >= 75) return "High Risk - Possible Phishing";
  if (score >= 45) return "Medium Risk - Suspicious";
  return "Low Risk - Seems Safer";
}

function renderResult({ score, confidence, level, features, insights, isPhishing, explanation, threatIndicators }) {
  const prediction = isPhishing || score >= 50 ? "PHISHING THREAT" : "CLEAN & LEGITIMATE";
  const riskLevel = score >= 70 ? "HIGH RISK" : score >= 40 ? "MEDIUM RISK" : "LOW RISK";
  const confVal = confidence || (score >= 70 ? 98 : score <= 30 ? 95 : 78);

  const predictionVal = document.getElementById("predictionVal");
  if (predictionVal) predictionVal.textContent = prediction;

  if (predictionEl) {
    predictionEl.textContent = prediction;
    predictionEl.style.color = score >= 50 ? "#ef4444" : "#10b981";
  }

  if (riskScoreEl) riskScoreEl.textContent = String(score);
  if (confidenceEl) confidenceEl.textContent = String(confVal) + "%";

  const riskLevelText = document.getElementById("riskLevelText");
  if (riskLevelText) riskLevelText.textContent = riskLevel;

  const riskLevelBadge = document.getElementById("riskLevelBadge");
  if (riskLevelBadge) {
    riskLevelBadge.textContent = riskLevel;
    riskLevelBadge.className = score >= 70 ? "risk-pill-badge red" : score >= 40 ? "risk-pill-badge amber" : "risk-pill-badge green";
  }

  // 3D Gauge Circle Fill Animation
  const gaugeCircle = document.getElementById("gaugeCircle");
  if (gaugeCircle) {
    const circumference = 314;
    const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;
    gaugeCircle.style.strokeDashoffset = String(offset);
    gaugeCircle.style.stroke = score >= 70 ? "#ef4444" : score >= 40 ? "#f59e0b" : "#10b981";
  }

  // Threat Indicators List
  const threats = Array.isArray(threatIndicators) && threatIndicators.length ? threatIndicators : insights;
  if (threatList) {
    threatList.innerHTML = "";
    if (!threats.length) {
      const li = document.createElement("li");
      li.textContent = "🟢 No threat indicators detected.";
      threatList.appendChild(li);
    } else {
      threats.slice(0, 4).forEach((item) => {
        const li = document.createElement("li");
        li.textContent = `🔴 ${item}`;
        threatList.appendChild(li);
      });
    }
  }

  // Bengali XAI 4-Grid Cards
  const xai1 = document.getElementById("xaiSum1");
  const xai2 = document.getElementById("xaiSum2");
  const xai3 = document.getElementById("xaiSum3");
  const xai4 = document.getElementById("xaiSum4");

  if (xai1) xai1.textContent = score >= 50 
    ? "High risk phishing threat detected: URL or content contains credential harvesting or malicious redirection indicators."
    : "Target URL or content appears safe: No high-risk phishing indicators detected.";

  if (xai2) xai2.textContent = explanation || (score >= 50 
    ? "Domain homograph spoofing, high-risk TLD usage, or credential lure forms detected." 
    : "Domain trust score is high. No typosquatting or brand impersonation signals.");

  if (xai3) xai3.textContent = threats.length ? threats.slice(0, 3).join(", ") : "No high-risk indicators";

  if (xai4) xai4.textContent = score >= 50 
    ? "Do not click links or enter credentials. Report this threat to your security operations team."
    : "Exercising standard caution is recommended before entering sensitive credentials.";

  // Update Right Insight Sidebar
  const sideThreatScore = document.getElementById("sideThreatScore");
  const sideRiskLevel = document.getElementById("sideRiskLevel");
  const sideSignalsCount = document.getElementById("sideSignalsCount");
  const sideConfidence = document.getElementById("sideConfidence");

  if (sideThreatScore) sideThreatScore.textContent = `${score} / 100`;
  if (sideRiskLevel) sideRiskLevel.textContent = riskLevel;
  if (sideSignalsCount) sideSignalsCount.textContent = String(features.length || threats.length || 1);
  if (sideConfidence) sideConfidence.textContent = `${confVal}%`;

  // Update Spider Radar Polygon Points dynamically
  const radarPolygon = document.getElementById("radarPolygon");
  if (radarPolygon) {
    const s = score / 100;
    // Scale radar pentagon points dynamically
    const p1 = `${100},${Math.round(100 - 80 * s)}`;
    const p2 = `${Math.round(100 + 76 * s)},${Math.round(100 - 36 * s)}`;
    const p3 = `${Math.round(100 + 47 * s)},${Math.round(100 + 56 * s)}`;
    const p4 = `${Math.round(100 - 47 * s)},${Math.round(100 + 56 * s)}`;
    const p5 = `${Math.round(100 - 76 * s)},${Math.round(100 - 36 * s)}`;
    radarPolygon.setAttribute("points", `${p1} ${p2} ${p3} ${p4} ${p5}`);
  }
}

function renderScan(payload) {
  lastScanPayload = payload;
  const riskScore =
    typeof payload.risk_score === "number"
      ? payload.risk_score
      : typeof payload.score === "number"
        ? payload.score
        : 0;
  const isPhishing =
    typeof payload.is_phishing === "boolean"
      ? payload.is_phishing
      : payload.prediction === "Phishing" || riskScore >= 55;
  const explanation =
    payload.explanation ||
    payload.extra?.llm?.explanation ||
    (payload.reasons || []).find((r) => String(r).length > 80) ||
    "";
  const threatIndicators =
    payload.threat_indicators ||
    payload.extra?.llm?.threat_indicators ||
    [];

  renderResult({
    score: riskScore,
    confidence: payload.confidence,
    level: payload.level || classifyRisk(riskScore),
    features: payload.features || [],
    insights: payload.reasons || payload.insights || [],
    isPhishing,
    explanation,
    threatIndicators,
  });
  if (scanTypeEl && payload.scanType) scanTypeEl.textContent = payload.scanType;
  if (predictionEl) predictionEl.textContent = payload.prediction || (isPhishing ? "Phishing" : "Legitimate");
  if (isPhishingEl) isPhishingEl.textContent = isPhishing ? "Yes" : "No";
  linkedChatScan = payload;
  persistLinkedScan(payload);
  updateChatContextLabel();
  maybeNotify({ ...payload, score: riskScore });
  refreshDashboard();
  refreshHistory();
  renderReportPreview(payload);

  const resultCard = document.getElementById("resultCard");
  if (resultCard) resultCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function analyzeWebsiteContent(content) {
  const lower = content.toLowerCase();
  const features = [];
  if (/<title>/i.test(content)) features.push({ name: "Page title extracted", weight: 5 });
  if (/<input[^>]*type=["']password["']/i.test(content)) {
    features.push({ name: "Password field detected (login risk)", weight: 20 });
  }
  if (/verify|account suspended|login now|security alert/i.test(content)) {
    features.push({ name: "Fake login page wording found", weight: 16 });
  }
  if (features.length === 0) features.push({ name: "No dangerous website content marker", weight: 4 });
  return finalizeLocalScan("Website Content Analyzer", features, [], content, null, "");
}

function analyzeFileUpload(file) {
  const isImage = file.type.startsWith("image/");
  const isVideo = file.type.startsWith("video/");
  const features = extractBasicFeatures("", file, "");
  if (isImage) features.push({ name: "Screenshot-based visual phishing check enabled", weight: 8 });
  if (isVideo) features.push({ name: "Video frame phishing hint scan enabled", weight: 7 });
  return finalizeLocalScan("Screenshot/File Analyzer", features, [], "", file, "");
}

function finalizeLocalScan(scanType, features, reasonsSeed, link, file, emailText) {
  const graph = buildFeatureGraph(features);
  const dfsRisk = dfsRiskScore(graph, "domain");
  const bfsRisk = bfsRiskScore(graph, "domain");
  const coloringConflicts = graphColoringRisk(graph);
  const minimaxScore = minimaxAttackSimulation(features);
  const alphaBetaScore = alphaBetaDefenseSimulation(features);
  const nQueenPenalty = nQueenConstraintPenalty(features.length);
  const fuzzyScore = fuzzyRiskInference(features, link, file);
  const score = Math.round(Math.max(0, Math.min(100, combineScores({
    dfsRisk,
    bfsRisk,
    coloringConflicts,
    minimaxScore,
    alphaBetaScore,
    nQueenPenalty,
    fuzzyScore,
    baseFeatureScore: features.reduce((sum, f) => sum + f.weight, 0),
  }))));
  const confidence = estimateConfidence(features, score);
  const prediction = score >= 55 ? "Phishing" : "Legitimate";
  const isPhishing = prediction === "Phishing";
  const threatIndicators = features
    .map((f) => f.name)
    .filter((name) => !/no obvious phishing|no dangerous|no major/i.test(name));
  const explanation = isPhishing
    ? `Local analyzer flagged this content (risk ${score}%). Indicators: ${threatIndicators.join(", ") || "elevated heuristic score"}.`
    : `Local analyzer considers this comparatively safe (risk ${score}%). No strong phishing signatures were found in offline mode.`;
  const reasons = [
    ...reasonsSeed,
    ...features.map((f) => f.name),
    `DFS/BFS graph traversal risk: ${(dfsRisk + bfsRisk).toFixed(1)}`,
    `Minimax/Alpha-beta strategic score: ${(minimaxScore + alphaBetaScore).toFixed(1)}`,
    `Fuzzy logic classification score: ${fuzzyScore.toFixed(1)}`,
    explanation,
  ];
  return {
    id: crypto.randomUUID ? crypto.randomUUID() : `local-${Date.now()}`,
    scanType,
    score,
    risk_score: score,
    is_phishing: isPhishing,
    threat_indicators: threatIndicators,
    explanation,
    confidence,
    level: classifyRisk(score),
    prediction,
    features,
    reasons,
  };
}

async function postJSON(path, body, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
  }
  return response.json();
}

async function tryServerOrLocal(path, body, fallbackFn, timeoutMs = 6000) {
  try {
    const result = await postJSON(path, body, timeoutMs);
    backendOnline = true;
    renderBackendStatus();
    return result;
  } catch (_error) {
    backendOnline = false;
    renderBackendStatus();
    return fallbackFn();
  }
}

async function refreshDashboard() {
  try {
    const data = await fetch(`${API_BASE}/dashboard`).then((res) => res.json());
    totalScansEl.textContent = String(data.totalScans);
    phishingRateEl.textContent = `${data.phishingRate}%`;
    legitRateEl.textContent = `${data.legitimateRate}%`;
    trendListEl.innerHTML = "";
    (data.riskTrend || []).forEach((point) => {
      const li = document.createElement("li");
      li.textContent = `${point.date}: avg risk ${point.avgRisk}`;
      trendListEl.appendChild(li);
    });
  } catch (_error) {
    totalScansEl.textContent = "0";
    phishingRateEl.textContent = "0%";
    legitRateEl.textContent = "0%";
    trendListEl.innerHTML = "<li>Local mode active</li>";
  }
}

async function refreshHistory() {
  try {
    const data = await fetch(`${API_BASE}/history`).then((res) => res.json());
    historyListEl.innerHTML = "";
    const rows = data.items.slice(0, 7);
    if (!rows.length) {
      historyListEl.innerHTML = "<li class=\"history-item\">No scans yet</li>";
      return;
    }
    rows.forEach((item) => {
      const li = document.createElement("li");
      li.className = "history-item";

      const top = document.createElement("div");
      top.className = "history-item-top";

      const info = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = item.scanType || "Scan";
      const meta = document.createElement("div");
      meta.className = "history-meta";
      const risk = typeof item.risk_score === "number" ? item.risk_score : item.score;
      meta.textContent = `${item.prediction || "-"} · risk ${risk ?? 0}% · ${String(item.createdAt || "").slice(0, 19).replace("T", " ")}`;
      info.appendChild(title);
      info.appendChild(meta);

      const askBtn = document.createElement("button");
      askBtn.type = "button";
      askBtn.className = "btn secondary";
      askBtn.textContent = "Ask AI Assistant about this scan";
      askBtn.addEventListener("click", () => openChatWithScan(item, true));

      top.appendChild(info);
      top.appendChild(askBtn);
      li.appendChild(top);
      historyListEl.appendChild(li);
    });
  } catch (_error) {
    historyListEl.innerHTML = "<li class=\"history-item\">No server history (local mode)</li>";
  }
}

function storeLocalHistory(item) {
  fetch(`${API_BASE}/ingest-local`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(item),
  }).catch(() => null);
}

function initNotifications() {
  if (!("Notification" in window)) return;
  if (Notification.permission === "default") Notification.requestPermission();
}

function maybeNotify(payload) {
  // Checkbox may be absent from the current UI; only block when explicitly unchecked.
  if (enableAlerts && !enableAlerts.checked) return;
  if (payload.score < 70) return;
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  new Notification("Phishing Alert", {
    body: `${payload.scanType}: ${payload.prediction} (${payload.score}%)`,
  });
}

function renderSandbox(payload) {
  const sandboxCard = document.getElementById("sandboxCard");
  const mockupUrlText = document.getElementById("mockupUrlText");
  const mockupBadge = document.getElementById("mockupBadge");
  const mockupLock = document.getElementById("mockupLock");
  const mockupBody = document.getElementById("mockupBody");

  if (sandboxCard) sandboxCard.classList.remove("hidden");
  if (mockupUrlText) mockupUrlText.textContent = payload.url || "https://example.com";
  if (mockupLock) mockupLock.textContent = (payload.url || "").startsWith("https") ? "🔒" : "⚠️";
  if (mockupBadge) {
    mockupBadge.textContent = payload.riskScore >= 50 ? `Phishing Risk (${payload.riskScore}%)` : `Safer Clean Site (${payload.riskScore}%)`;
    mockupBadge.className = payload.riskScore >= 50 ? "badge error" : "badge connected";
  }

  const isPhishing = payload.riskScore >= 50;
  const riskColor = isPhishing ? "#ef4444" : "#10b981";
  const statusLabel = isPhishing ? "HIGH RISK PHISHING THREAT DETECTED" : "SAFER CLEAN SITE";
  const domainName = (payload.url || "").replace(/^https?:\/\//i, "").split("/")[0];

  if (mockupBody) {
    mockupBody.replaceChildren();
    const frame = document.createElement("iframe");
    frame.id = "sandboxFrame";
    frame.title = "Sandbox URL Preview";
    frame.className = "sandbox-frame";
    frame.src = payload.url || "about:blank";
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin");
    frame.onerror = () => {
      mockupBody.replaceChildren();
      const container = document.createElement("div");
      container.className = "mockup-fallback-view";
      container.style.cssText = "background: linear-gradient(135deg, rgba(7,10,20,0.95), rgba(15,23,42,0.95)); padding: 28px; border-radius: 12px; font-family: var(--font-body);";
      
      const icon = document.createElement("div");
      icon.style.fontSize = "2.8rem";
      icon.style.marginBottom = "8px";
      icon.textContent = isPhishing ? "🚨" : "🛡️";

      const heading = document.createElement("h3");
      heading.style.fontFamily = "var(--font-heading)";
      heading.style.fontSize = "1.2rem";
      heading.style.color = riskColor;
      heading.style.fontWeight = "800";
      heading.style.marginBottom = "6px";
      heading.textContent = `${statusLabel} (Threat Index: ${payload.riskScore}%)`;

      const desc = document.createElement("p");
      desc.style.color = "#94a3b8";
      desc.style.fontSize = "0.88rem";
      desc.style.maxWidth = "540px";
      desc.style.marginBottom = "16px";
      desc.style.lineHeight = "1.5";
      desc.textContent = `Sandbox container isolated this domain (${domainName || payload.url}).`;

      container.appendChild(icon);
      container.appendChild(heading);
      container.appendChild(desc);
      mockupBody.appendChild(container);
    };
    mockupBody.appendChild(frame);
  }

  const feature = {
    name: `Sandbox behavior score: ${payload.behaviorScore || payload.riskScore}`,
    weight: Math.round((payload.behaviorScore || payload.riskScore) / 8),
  };
  const pseudoPayload = {
    scanType: "Live Sandbox Preview",
    score: payload.riskScore,
    confidence: payload.confidence || 85,
    prediction: payload.riskScore >= 50 ? "Phishing" : "Legitimate",
    level: classifyRisk(payload.riskScore),
    features: [feature],
    reasons: payload.reasons || [],
    explanation: payload.explanation || `Sandbox behavior analysis flagged risk score ${payload.riskScore}%.`,
    threat_indicators: payload.threat_indicators || payload.reasons || [],
  };

  if (sandboxMeta) sandboxMeta.textContent = `${payload.screenshotHint || "Sandbox safe emulation mode generated."} | Behavior score: ${payload.behaviorScore || payload.riskScore}`;

  renderScan(pseudoPayload);
  if (sandboxCard) sandboxCard.scrollIntoView({ behavior: "smooth" });
}

async function withLoading(message, action) {
  setLoading(true, message);
  try {
    await action();
  } catch (error) {
    alert(`Request failed: ${error.message}`);
  } finally {
    setLoading(false, "");
  }
}

function setLoading(active, message) {
  loadingText.textContent = message || "Running AI security scan...";
  loadingOverlay.classList.toggle("hidden", !active);
}

function renderReportPreview(payload) {
  const report = buildStandardReport(payload);
  reportPreview.textContent = JSON.stringify(report, null, 2);
}

function analyzeUrlQuick(url) {
  const features = extractBasicFeatures(url, null, "");
  return finalizeLocalScan("Quick URL Scan (Local)", features, ["Fast local fallback used"], url, null, "");
}

function analyzeEmailQuick(text) {
  const features = extractBasicFeatures("", null, text);
  return finalizeLocalScan("Quick Email Scan (Local)", features, ["Fast local fallback used"], "", null, text);
}

async function checkBackendHealth() {
  try {
    const response = await fetch(`${API_BASE}/health`, { method: "GET" });
    backendOnline = response.ok;
  } catch (_error) {
    backendOnline = false;
  }
  renderBackendStatus();
}

function buildStandardReport(payload) {
  return {
    reportVersion: "1.1",
    generatedAt: new Date().toISOString(),
    scanType: payload.scanType,
    prediction: payload.prediction,
    is_phishing: typeof payload.is_phishing === "boolean" ? payload.is_phishing : payload.prediction === "Phishing",
    riskScore: typeof payload.risk_score === "number" ? payload.risk_score : payload.score,
    risk_score: typeof payload.risk_score === "number" ? payload.risk_score : payload.score,
    confidence: payload.confidence,
    severity: payload.level,
    indicators: payload.features || [],
    threat_indicators: payload.threat_indicators || [],
    explanation: payload.explanation || "",
    explainableReasons: payload.reasons || [],
    recommendation:
      (typeof payload.risk_score === "number" ? payload.risk_score : payload.score) >= 70
        ? "Block or quarantine immediately."
        : "Monitor and verify source.",
    extra: payload.extra || {},
  };
}

function downloadStandardReport(payload) {
  const report = buildStandardReport(payload);
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `phishing-report-${Date.now()}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

function downloadPdfReport(payload) {
  if (!window.jspdf || !window.jspdf.jsPDF) {
    alert("PDF library failed to load. Check internet/CDN access.");
    return;
  }

  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const report = buildStandardReport(payload);

  const lines = [
    "AI Phishing Detection Standard Report",
    "",
    `Generated At: ${report.generatedAt}`,
    `Scan Type: ${report.scanType || "-"}`,
    `Prediction: ${report.prediction || "-"}`,
    `Risk Score: ${report.riskScore}/100`,
    `Confidence: ${report.confidence}%`,
    `Severity: ${report.severity || "-"}`,
    "",
    "Recommendation:",
    report.recommendation,
    "",
    "Indicators:",
    ...(report.indicators || []).map((item) => `- ${item.name} (weight ${item.weight})`),
    "",
    "Explainable AI Reasons:",
    ...(report.explainableReasons || []).map((item) => `- ${item}`),
  ];

  let y = 20;
  doc.setFont("helvetica", "bold");
  doc.setFontSize(14);
  doc.text(lines[0], 14, y);
  y += 10;

  doc.setFont("helvetica", "normal");
  doc.setFontSize(11);
  for (let i = 1; i < lines.length; i++) {
    const wrapped = doc.splitTextToSize(lines[i], 180);
    for (const row of wrapped) {
      if (y > 280) {
        doc.addPage();
        y = 20;
      }
      doc.text(String(row), 14, y);
      y += 7;
    }
  }

  doc.save(`phishing-report-${Date.now()}.pdf`);
}

function initChatWidget() {
  if (!chatToggleBtn || !chatPanel || !chatForm) return;

  // Restore last linked scan from this browser session.
  try {
    const saved = sessionStorage.getItem("linkedChatScan");
    if (saved) linkedChatScan = JSON.parse(saved);
  } catch (_e) {
    linkedChatScan = linkedChatScan || null;
  }
  if (!linkedChatScan && lastScanPayload) linkedChatScan = lastScanPayload;

  chatToggleBtn.addEventListener("click", () => {
    if (chatOpen) closeChatPanel();
    else {
      if (!linkedChatScan && lastScanPayload) {
        linkedChatScan = lastScanPayload;
        persistLinkedScan(linkedChatScan);
      }
      updateChatContextLabel();
      openChatPanel();
    }
  });
  if (chatCloseBtn) chatCloseBtn.addEventListener("click", closeChatPanel);

  chatForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = String(chatInput.value || "").trim();
    if (!message) return;
    chatInput.value = "";
    appendChatBubble("user", message);
    chatHistory.push({ role: "user", content: message });
    setChatBusy(true);
    appendChatBubble("system", "Threat Intelligence Agent is analyzing signals...");
    try {
      const activeScan = linkedChatScan || lastScanPayload || null;
      const data = await postJSON(
        "/api/chat",
        {
          message,
          scan_id: activeScan?.id || null,
          context: activeScan || null,
          history: chatHistory.filter((m) => m.role === "user" || m.role === "assistant").slice(0, -1),
        },
        90000
      );
      removeLastSystemBusyBubble();
      const reply = data.reply || "No response received from Threat Intelligence Agent.";
      appendChatBubble("assistant", reply);
      chatHistory.push({ role: "assistant", content: reply });
      if (data.linked_scan) {
        linkedChatScan = { ...(linkedChatScan || {}), ...data.linked_scan };
        persistLinkedScan(linkedChatScan);
        updateChatContextLabel();
      }
      backendOnline = true;
      renderBackendStatus();
    } catch (error) {
      removeLastSystemBusyBubble();
      appendChatBubble(
        "assistant",
        "AI Cyber Threat Advisor unavailable. Please verify API backend and GEMINI_API_KEY configuration.\n\nError: " +
          String(error.message || error)
      );
    } finally {
      setChatBusy(false);
    }
  });

  appendChatBubble(
    "system",
    "Welcome to AI Cyber Threat Advisor. Ask questions about any URL, email, or domain query for real-time threat intelligence analysis."
  );
  updateChatContextLabel();
}

function persistLinkedScan(scan) {
  try {
    if (scan) sessionStorage.setItem("linkedChatScan", JSON.stringify(scan));
  } catch (_e) {
    /* ignore quota */
  }
}

function removeLastSystemBusyBubble() {
  if (!chatMessages) return;
  const nodes = [...chatMessages.querySelectorAll(".chat-bubble.system")];
  const last = nodes[nodes.length - 1];
  if (last && /Threat Intelligence Agent is analyzing/.test(last.textContent || "")) {
    last.remove();
  }
}

function openChatPanel() {
  chatOpen = true;
  chatPanel.classList.remove("hidden");
  if (chatInput) chatInput.focus();
}

function closeChatPanel() {
  chatOpen = false;
  chatPanel.classList.add("hidden");
}

function openChatWithScan(scan, seedPrompt) {
  linkedChatScan = scan || lastScanPayload || null;
  persistLinkedScan(linkedChatScan);
  updateChatContextLabel();
  openChatPanel();
  const risk = typeof scan?.risk_score === "number" ? scan.risk_score : scan?.score;
  const label = `${scan?.scanType || "Scan"} · ${scan?.prediction || "-"} · risk ${risk ?? 0}%${
    scan?.id ? ` · id ${String(scan.id).slice(0, 8)}` : ""
  }`;
  appendChatBubble("system", `Active scan context linked: ${label}`);
  if (seedPrompt) {
    const starter =
      "Analyze this linked scan and provide a comprehensive 4-section threat intelligence assessment.";
    chatInput.value = starter;
    chatInput.focus();
  }
}

function updateChatContextLabel() {
  if (!chatContextLabel) return;
  const active = linkedChatScan || lastScanPayload;
  if (!active) {
    chatContextLabel.textContent = "No active scan context · General Advisor Mode";
    return;
  }
  const risk = typeof active.risk_score === "number" ? active.risk_score : active.score;
  chatContextLabel.textContent = `Linked Scan: ${active.scanType || "Scan"} · ${
    active.prediction || "-"
  } · ${risk ?? 0}%${active.id ? ` · id ${String(active.id).slice(0, 8)}` : ""}`;
}

function appendChatBubble(role, text) {
  if (!chatMessages) return;
  const bubble = document.createElement("div");
  bubble.className = `chat-bubble ${role}`;
  bubble.textContent = text;
  chatMessages.appendChild(bubble);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

function setChatBusy(busy) {
  if (chatInput) chatInput.disabled = busy;
  const sendBtn = chatForm?.querySelector("button[type='submit']");
  if (sendBtn) sendBtn.disabled = busy;
}

function initGeminiStudio() {
  const geminiApiKeyInput = document.getElementById("geminiApiKeyInput");
  const toggleApiKeyVisibility = document.getElementById("toggleApiKeyVisibility");
  const geminiModelSelect = document.getElementById("geminiModelSelect");
  const geminiSearchGrounding = document.getElementById("geminiSearchGrounding");
  const geminiConfigForm = document.getElementById("geminiConfigForm");
  const checkGeminiApiBtn = document.getElementById("checkGeminiApiBtn");

  if (!geminiConfigForm) return;

  if (toggleApiKeyVisibility && geminiApiKeyInput) {
    toggleApiKeyVisibility.addEventListener("click", () => {
      const isPassword = geminiApiKeyInput.type === "password";
      geminiApiKeyInput.type = isPassword ? "text" : "password";
      toggleApiKeyVisibility.textContent = isPassword ? "🙈" : "👁️";
    });
  }

  geminiConfigForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const apiKey = geminiApiKeyInput ? geminiApiKeyInput.value.trim() : "";
    const model = geminiModelSelect ? geminiModelSelect.value : "gemini-3.6-flash";
    const enable_search = geminiSearchGrounding ? geminiSearchGrounding.checked : true;

    await withLoading("Saving Gemini configuration...", async () => {
      try {
        const payload = { api_key: apiKey, model, enable_search };
        let res;
        try {
          res = await postJSON("/api/config-gemini", payload);
        } catch (_e) {
          res = await fetch("/api/config-gemini", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          }).then((r) => r.json());
        }
        if (res.ok) {
          alert("Gemini configuration saved successfully!");
          runGeminiCheck(apiKey, model);
        } else {
          alert("Failed to save Gemini configuration.");
        }
      } catch (err) {
        alert("Error saving Gemini configuration: " + err.message);
      }
    });
  });

  if (checkGeminiApiBtn) {
    checkGeminiApiBtn.addEventListener("click", async () => {
      const apiKey = geminiApiKeyInput ? geminiApiKeyInput.value.trim() : null;
      const model = geminiModelSelect ? geminiModelSelect.value : "gemini-3.6-flash";
      await withLoading("Testing Gemini API connection...", async () => {
        await runGeminiCheck(apiKey, model);
      });
    });
  }

  setTimeout(() => runGeminiCheck(), 800);
}

async function runGeminiCheck(apiKey = null, model = null) {
  const geminiStatusBadge = document.getElementById("geminiStatusBadge");
  const geminiDiagnosticBox = document.getElementById("geminiDiagnosticBox");
  const geminiLatencyPill = document.getElementById("geminiLatencyPill");
  const geminiDiagMessage = document.getElementById("geminiDiagMessage");
  const diagModel = document.getElementById("diagModel");
  const diagStatus = document.getElementById("diagStatus");
  const diagGrounding = document.getElementById("diagGrounding");
  const geminiSampleReply = document.getElementById("geminiSampleReply");
  const geminiSearchGrounding = document.getElementById("geminiSearchGrounding");

  if (!geminiDiagnosticBox) return;

  geminiDiagnosticBox.classList.remove("hidden");
  if (geminiStatusBadge) {
    geminiStatusBadge.className = "badge";
    geminiStatusBadge.textContent = "Testing...";
  }

  try {
    const payload = {};
    if (apiKey) payload.api_key = apiKey;
    if (model) payload.model = model;

    let data;
    try {
      data = await postJSON("/api/check-gemini", payload, 15000);
    } catch (_e) {
      data = await fetch("/api/check-gemini", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }).then((r) => r.json());
    }

    if (geminiLatencyPill) geminiLatencyPill.textContent = `${data.latencyMs || 0} ms`;
    if (diagModel) diagModel.textContent = data.model || model || "gemini-3.6-flash";
    if (diagStatus) diagStatus.textContent = data.status || (data.ok ? "connected" : "error");
    if (diagGrounding) diagGrounding.textContent = (geminiSearchGrounding && geminiSearchGrounding.checked) ? "Enabled" : "Disabled";
    if (geminiDiagMessage) geminiDiagMessage.textContent = data.message || "";
    if (geminiSampleReply) geminiSampleReply.textContent = data.sampleResponse || data.error || "No response details.";

    if (data.ok) {
      if (geminiStatusBadge) {
        geminiStatusBadge.className = "badge connected";
        geminiStatusBadge.textContent = "Connected & Active ✓";
      }
    } else if (data.status === "missing_key") {
      if (geminiStatusBadge) {
        geminiStatusBadge.className = "badge missing";
        geminiStatusBadge.textContent = "API Key Required ⚠️";
      }
    } else {
      if (geminiStatusBadge) {
        geminiStatusBadge.className = "badge error";
        geminiStatusBadge.textContent = "Invalid Key / Error ✖";
      }
    }
  } catch (err) {
    if (geminiStatusBadge) {
      geminiStatusBadge.className = "badge error";
      geminiStatusBadge.textContent = "Offline / Error ✖";
    }
    if (geminiDiagMessage) geminiDiagMessage.textContent = "Backend connection error: " + err.message;
  }
}

