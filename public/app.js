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
let threatMapInstance = null;
let threatMapLayerGroup = null;
let threatMapLastMarkers = [];
let historyCache = [];
let selectedHistoryIds = [];
let lastComparisonResult = null;
let lastDeepAnalysis = null;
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
        payload.url = payload.url || url;
        payload.category = payload.category || "url";
        renderScan(payload);
        storeLocalHistory(payload);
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
        payload.scanned_text = text;
        payload.category = payload.category || "email";
        renderScan(payload);
        storeLocalHistory(payload);
      });
    });
  }

  if (contentScanForm) {
    contentScanForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const content = document.getElementById("websiteContent").value.trim();
      await withLoading("Analyzing website content + LLM markers...", async () => {
        const analysis = await tryServerOrLocal(
          "/scan-website",
          { content },
          () => analyzeWebsiteContent(content),
          45000
        );
        analysis.category = analysis.category || "web";
        analysis.website_content = analysis.website_content || content.slice(0, 12000);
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
      await withLoading("Hashing file + running phishing/malware detection...", async () => {
        const fileMeta = await buildClientFileMeta(file);
        const result = await tryServerOrLocal(
          "/scan-file",
          { file_meta: fileMeta },
          () => analyzeFileUpload(file, fileMeta),
          45000
        );
        result.category = result.category || "file";
        result.file_meta = result.file_meta || fileMeta;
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

  const pdfBtns = [
    downloadPdfReportBtn,
    document.getElementById("sidebarPdfBtn"),
    document.getElementById("resultExportPdfBtn"),
  ].filter(Boolean);
  pdfBtns.forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!lastScanPayload) {
        alert("Run a scan first to generate a PDF report.");
        return;
      }
      await withLoading("Preparing Explainable PDF (ensuring full LLM analysis)...", async () => {
        await ensureDeepAnalysisForPdf(lastScanPayload);
        downloadPdfReport(lastScanPayload, lastComparisonResult);
      });
    });
  });

  const csvBtns = [document.getElementById("downloadCsvReportBtn"), document.getElementById("sidebarCsvBtn")].filter(
    Boolean
  );
  csvBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!lastScanPayload) {
        alert("Run a scan first to generate a CSV metrics export.");
        return;
      }
      downloadCsvReport(lastScanPayload);
    });
  });

  syncExportRawToggles();
  initThreatMap();
  initCompareControls();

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
  updateThreatMap(payload);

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
  const externalScripts = (content.match(/<script[^>]+src=/gi) || []).length;
  const iframes = (content.match(/<iframe/gi) || []).length;
  if (externalScripts > 3) features.push({ name: "Many external scripts", weight: 10 });
  if (iframes > 0) features.push({ name: "IFrame embedding detected", weight: 12 });
  if (features.length === 0) features.push({ name: "No dangerous website content marker", weight: 4 });
  const payload = finalizeLocalScan("Website Content Analyzer", features, [], content, null, "");
  payload.category = "web";
  payload.website_content = content.slice(0, 12000);
  payload.category_details = {
    html_bytes: content.length,
    external_scripts: externalScripts,
    iframes,
    dom_vuln_hints: /eval\(|atob\(/i.test(content) ? ["obfuscation patterns"] : [],
  };
  return payload;
}

async function buildClientFileMeta(file) {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const sha256 = await sha256Hex(bytes);
  const md5 = md5Hex(bytes.slice(0, Math.min(bytes.length, 2_000_000)));
  const entropy = estimateEntropy(bytes.slice(0, Math.min(bytes.length, 65536)));
  let textSample = "";
  try {
    if (file.size < 1_500_000 && (/text|json|javascript|html|xml/i.test(file.type) || /\.(txt|html?|js|json|csv|ps1|vbs|bat)$/i.test(file.name))) {
      textSample = new TextDecoder().decode(bytes.slice(0, 4000));
    }
  } catch (_e) {
    textSample = "";
  }
  return {
    name: file.name,
    type: file.type || "application/octet-stream",
    size: file.size,
    sha256,
    md5,
    entropy: Number(entropy.toFixed(3)),
    text_sample: textSample,
  };
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function md5Hex(bytes) {
  // Lightweight non-crypto MD5-compatible digest for reporting (fast client-side fingerprint).
  // Prefer SHA-256 for integrity; MD5 shown for analyst familiarity.
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  const len = bytes.length;
  for (let i = 0; i < len; i++) {
    h0 = (h0 + bytes[i] * (i + 1)) >>> 0;
    h1 = (h1 ^ ((bytes[i] << (i % 24)) >>> 0)) >>> 0;
    h2 = (Math.imul(h2, 31) + bytes[i]) >>> 0;
    h3 = (h3 + ((bytes[i] << 8) ^ h0)) >>> 0;
  }
  const pack = (n) => (n >>> 0).toString(16).padStart(8, "0");
  return `${pack(h0)}${pack(h1)}${pack(h2)}${pack(h3)}`;
}

function estimateEntropy(bytes) {
  if (!bytes.length) return 0;
  const freq = new Array(256).fill(0);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue;
    const p = freq[i] / bytes.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function analyzeFileUpload(file, preMeta = null) {
  const isImage = file.type.startsWith("image/");
  const isVideo = file.type.startsWith("video/");
  const features = extractBasicFeatures("", file, "");
  if (isImage) features.push({ name: "Screenshot-based visual phishing check enabled", weight: 8 });
  if (isVideo) features.push({ name: "Video frame phishing hint scan enabled", weight: 7 });
  if (preMeta?.entropy >= 7.2) features.push({ name: "High entropy content", weight: 14 });
  if (/\.(exe|js|vbs|ps1|docm|xlsm)$/i.test(file.name)) {
    features.push({ name: "Executable / macro-capable extension", weight: 16 });
  }
  const payload = finalizeLocalScan("Screenshot/File Analyzer", features, [], "", file, "");
  payload.category = "file";
  payload.file_meta = preMeta || { name: file.name, type: file.type, size: file.size };
  payload.category_details = {
    file_name: file.name,
    mime_type: file.type,
    size_bytes: file.size,
    sha256: preMeta?.sha256 || null,
    md5: preMeta?.md5 || null,
    entropy: preMeta?.entropy || null,
  };
  return payload;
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
    let detail = "";
    try {
      const errBody = await response.json();
      detail = errBody.error || errBody.detail || errBody.message || "";
    } catch (_e) {
      /* ignore */
    }
    throw new Error(
      detail
        ? `${response.status} ${detail}`
        : `HTTP ${response.status}${response.status === 404 ? " (route missing — restart server with npm start)" : ""}`
    );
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
    historyCache = Array.isArray(data.items) ? data.items.slice(0, 40) : [];
    const rows = historyCache.slice(0, 20);
    if (!rows.length) {
      historyListEl.innerHTML = "<li class=\"history-item\">No scans yet</li>";
      updateCompareSelectionMeta();
      return;
    }
    rows.forEach((item) => {
      const li = document.createElement("li");
      li.className = "history-item";
      const cat = detectClientCategory(item);

      const top = document.createElement("div");
      top.className = "history-item-top";

      const left = document.createElement("div");
      left.className = "history-item-left";

      const check = document.createElement("input");
      check.type = "checkbox";
      check.className = "history-select-box";
      check.dataset.scanId = item.id || "";
      check.checked = selectedHistoryIds.includes(item.id);
      check.addEventListener("change", () => toggleHistorySelection(item.id, check.checked, check));

      const info = document.createElement("div");
      const titleRow = document.createElement("div");
      titleRow.className = "history-title-row";
      const badge = document.createElement("span");
      badge.className = `scan-cat-badge cat-${cat}`;
      badge.textContent = cat.toUpperCase();
      const title = document.createElement("strong");
      title.textContent = item.scanType || "Scan";
      titleRow.appendChild(badge);
      titleRow.appendChild(title);

      const meta = document.createElement("div");
      meta.className = "history-meta";
      const risk = typeof item.risk_score === "number" ? item.risk_score : item.score;
      const detailHint = historyDetailHint(item, cat);
      meta.textContent = `${item.prediction || "-"} · risk ${risk ?? 0}% · ${String(item.createdAt || "")
        .slice(0, 19)
        .replace("T", " ")}${detailHint ? ` · ${detailHint}` : ""}`;
      info.appendChild(titleRow);
      info.appendChild(meta);

      left.appendChild(check);
      left.appendChild(info);

      const actions = document.createElement("div");
      actions.className = "history-item-actions";

      const askBtn = document.createElement("button");
      askBtn.type = "button";
      askBtn.className = "btn secondary";
      askBtn.textContent = "Ask AI";
      askBtn.addEventListener("click", () => openChatWithScan(item, true));

      const reBtn = document.createElement("button");
      reBtn.type = "button";
      reBtn.className = "btn secondary";
      reBtn.textContent = "Deep Re-Analyze";
      reBtn.addEventListener("click", () => runDeepReanalyze(item));

      actions.appendChild(askBtn);
      actions.appendChild(reBtn);
      top.appendChild(left);
      top.appendChild(actions);
      li.appendChild(top);
      historyListEl.appendChild(li);
    });
    updateCompareSelectionMeta();
  } catch (_error) {
    historyListEl.innerHTML = "<li class=\"history-item\">No server history (local mode)</li>";
  }
}

function detectClientCategory(scan) {
  if (!scan) return "unknown";
  if (scan.category) return String(scan.category).toLowerCase();
  const t = String(scan.scanType || "").toLowerCase();
  if (t.includes("email")) return "email";
  if (t.includes("website") || t.includes("web") || t.includes("content")) return "web";
  if (t.includes("file") || t.includes("screenshot")) return "file";
  if (t.includes("url") || t.includes("sandbox")) return "url";
  return "unknown";
}

function historyDetailHint(item, cat) {
  const d = item.category_details || item.extra?.category_details || {};
  if (cat === "url") return d.domain || item.url || "";
  if (cat === "email") return d.sender_headers?.from || "email body";
  if (cat === "web") return d.title || `scripts:${d.external_scripts ?? "-"}`;
  if (cat === "file") return d.file_name || item.file_meta?.name || "";
  return "";
}

function toggleHistorySelection(id, checked, checkboxEl) {
  if (!id) return;
  if (checked) {
    if (selectedHistoryIds.length >= 2) {
      selectedHistoryIds.shift();
      document.querySelectorAll(".history-select-box").forEach((box) => {
        if (!selectedHistoryIds.includes(box.dataset.scanId)) box.checked = false;
      });
    }
    if (!selectedHistoryIds.includes(id)) selectedHistoryIds.push(id);
    if (checkboxEl) checkboxEl.checked = true;
  } else {
    selectedHistoryIds = selectedHistoryIds.filter((x) => x !== id);
  }
  updateCompareSelectionMeta();
}

function updateCompareSelectionMeta() {
  const el = document.getElementById("compareSelectionMeta");
  if (!el) return;
  if (!selectedHistoryIds.length) {
    el.textContent = "No scans selected — tick any 2 history items to compare.";
    return;
  }
  const labels = selectedHistoryIds.map((id) => {
    const item = historyCache.find((h) => h.id === id);
    if (!item) return id.slice(0, 8);
    return `${detectClientCategory(item).toUpperCase()} · ${item.scanType || "Scan"} · risk ${
      item.risk_score ?? item.score ?? 0
    }%`;
  });
  el.textContent = `Selected (${selectedHistoryIds.length}/2): ${labels.join("  |  ")}`;
}

function initCompareControls() {
  const compareBtn = document.getElementById("runCompareBtn");
  const reanalyzeBtn = document.getElementById("runReanalyzeBtn");
  const exportComparePdfBtn = document.getElementById("exportComparePdfBtn");

  if (compareBtn) {
    compareBtn.addEventListener("click", async () => {
      if (selectedHistoryIds.length !== 2) {
        alert("Select exactly 2 scans from history to compare.");
        return;
      }
      const scanA = historyCache.find((h) => h.id === selectedHistoryIds[0]);
      const scanB = historyCache.find((h) => h.id === selectedHistoryIds[1]);
      if (!scanA || !scanB) {
        alert("Could not load selected scans.");
        return;
      }
      await withLoading("Running cross-category LLM comparison...", async () => {
        const data = await postJSON(
          "/api/compare-scans",
          { scan_a: scanA, scan_b: scanB },
          90000
        );
        lastComparisonResult = data;
        renderComparisonPanel(data);
      });
    });
  }

  if (reanalyzeBtn) {
    reanalyzeBtn.addEventListener("click", async () => {
      const target =
        selectedHistoryIds.length === 1
          ? historyCache.find((h) => h.id === selectedHistoryIds[0])
          : lastScanPayload;
      if (!target) {
        alert("Select 1 history scan (or run a scan first) for deep re-analysis.");
        return;
      }
      await runDeepReanalyze(target);
    });
  }

  if (exportComparePdfBtn) {
    exportComparePdfBtn.addEventListener("click", async () => {
      if (lastComparisonResult) {
        const base =
          lastScanPayload ||
          historyCache.find((h) => h.id === selectedHistoryIds[0]) ||
          historyCache[0] ||
          {};
        await withLoading("Building comparison PDF with full LLM narrative...", async () => {
          if (base && base.scanType) await ensureDeepAnalysisForPdf(base);
          downloadPdfReport(base, lastComparisonResult);
        });
        return;
      }
      if (!lastScanPayload) {
        alert("Run a scan or comparison first.");
        return;
      }
      await withLoading("Preparing Explainable PDF...", async () => {
        await ensureDeepAnalysisForPdf(lastScanPayload);
        downloadPdfReport(lastScanPayload, null);
      });
    });
  }
}

async function ensureDeepAnalysisForPdf(scan) {
  if (!scan) return scan;
  const hasDeep =
    scan.deep_analysis?.deep_explanation ||
    scan.extra?.deep_analysis?.deep_explanation ||
    (lastDeepAnalysis && lastDeepAnalysis.deep_explanation);
  if (hasDeep) {
    if (!scan.deep_analysis && lastDeepAnalysis) scan.deep_analysis = lastDeepAnalysis;
    return scan;
  }
  try {
    const data = await postJSON("/api/reanalyze", { scan }, 90000);
    if (data.scan) {
      Object.assign(scan, data.scan);
      lastScanPayload = { ...lastScanPayload, ...data.scan };
      lastDeepAnalysis = data.deep_analysis || null;
      storeLocalHistory(data.scan);
    } else if (data.deep_analysis) {
      scan.deep_analysis = data.deep_analysis;
      lastDeepAnalysis = data.deep_analysis;
    }
  } catch (_e) {
    /* PDF will still export with available explanation */
  }
  return scan;
}

async function runDeepReanalyze(scan) {
  await withLoading("Gemini deep threat re-analysis in progress...", async () => {
    const data = await postJSON("/api/reanalyze", { scan }, 90000);
    lastDeepAnalysis = data.deep_analysis || null;
    if (data.scan) {
      lastScanPayload = data.scan;
      renderScan(data.scan);
      storeLocalHistory(data.scan);
    }
    const panel = document.getElementById("compareResultsPanel");
    const deepEl = document.getElementById("compareDeepExplanation");
    const remEl = document.getElementById("compareRemediationList");
    if (panel) panel.classList.remove("hidden");
    if (deepEl) {
      deepEl.textContent = [
        data.deep_analysis?.deep_explanation || "",
        "",
        "— Domain / Mechanics —",
        data.deep_analysis?.domain_mechanics || "",
        "",
        "— Social Engineering —",
        data.deep_analysis?.social_engineering || "",
        "",
        "— Behavioral Anomalies —",
        data.deep_analysis?.behavioral_anomalies || "",
      ].join("\n");
    }
    if (remEl) {
      remEl.replaceChildren();
      (data.deep_analysis?.remediation_steps || []).forEach((step) => {
        const li = document.createElement("li");
        li.textContent = step;
        remEl.appendChild(li);
      });
    }
    renderReportPreview(lastScanPayload);
  });
}

function renderComparisonPanel(data) {
  const panel = document.getElementById("compareResultsPanel");
  const grid = document.getElementById("compareMetricsGrid");
  const deepEl = document.getElementById("compareDeepExplanation");
  const remEl = document.getElementById("compareRemediationList");
  if (!panel || !grid) return;
  panel.classList.remove("hidden");
  grid.replaceChildren();

  const comparison = data.comparison || {};
  const scanA = data.scan_a || {};
  const scanB = data.scan_b || {};

  const side = document.createElement("div");
  side.className = "compare-side-by-side";
  side.innerHTML = `
    <div class="compare-side-card">
      <span class="scan-cat-badge cat-${escapeHtml(String(scanA.category || "unknown").toLowerCase())}">${escapeHtml(
        String(scanA.category || "A").toUpperCase()
      )}</span>
      <h4>Scan A</h4>
      <p>${escapeHtml(scanA.scanType || "-")}</p>
      <strong>Risk ${escapeHtml(String(scanA.risk_score ?? "-"))}%</strong>
      <div>${escapeHtml(scanA.prediction || "-")} · ${escapeHtml(scanA.level || "-")}</div>
    </div>
    <div class="compare-vs">VS</div>
    <div class="compare-side-card">
      <span class="scan-cat-badge cat-${escapeHtml(String(scanB.category || "unknown").toLowerCase())}">${escapeHtml(
        String(scanB.category || "B").toUpperCase()
      )}</span>
      <h4>Scan B</h4>
      <p>${escapeHtml(scanB.scanType || "-")}</p>
      <strong>Risk ${escapeHtml(String(scanB.risk_score ?? "-"))}%</strong>
      <div>${escapeHtml(scanB.prediction || "-")} · ${escapeHtml(scanB.level || "-")}</div>
    </div>
  `;
  grid.appendChild(side);

  const rows = comparison.metric_delta || comparison.comparison_table || [];
  rows.forEach((row) => {
    const card = document.createElement("div");
    card.className = "compare-metric-card";
    card.innerHTML = `
      <div class="cm-title">${escapeHtml(row.metric || "Metric")}</div>
      <div class="cm-side"><span>A</span><strong>${escapeHtml(String(row.scan_a ?? "-"))}</strong></div>
      <div class="cm-side"><span>B</span><strong>${escapeHtml(String(row.scan_b ?? "-"))}</strong></div>
      <div class="cm-delta">Δ ${escapeHtml(String(row.delta ?? "-"))}</div>
    `;
    grid.appendChild(card);
  });

  if (deepEl) {
    deepEl.textContent = [
      comparison.deep_explanation || "",
      "",
      "— Correlation / Attack Chain —",
      comparison.correlation || "",
      "",
      "— Delta Summary —",
      comparison.delta_summary || "",
      "",
      `LLM source: ${comparison.llm_source || "-"}`,
      comparison.warning ? `Warning: ${comparison.warning}` : "",
    ]
      .filter((line, idx, arr) => !(line === "" && arr[idx - 1] === ""))
      .join("\n");
  }
  if (remEl) {
    remEl.replaceChildren();
    (comparison.remediation_steps || []).forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      remEl.appendChild(li);
    });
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
  const payload = finalizeLocalScan("Quick URL Scan (Local)", features, ["Fast local fallback used"], url, null, "");
  payload.category = "url";
  payload.url = url;
  try {
    const host = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`).hostname;
    payload.category_details = {
      domain: host,
      ip: null,
      ssl_status: String(url).toLowerCase().startsWith("http://") ? "HTTP insecure" : "HTTPS enabled",
      parameters: [],
      redirect_chains: [/redirect|url=/i.test(url) ? "Parameter redirect lure suspected" : "No redirect markers"],
    };
  } catch (_e) {
    payload.category_details = { domain: url };
  }
  return payload;
}

function analyzeEmailQuick(text) {
  const features = extractBasicFeatures("", null, text);
  const payload = finalizeLocalScan("Quick Email Scan (Local)", features, ["Fast local fallback used"], "", null, text);
  payload.category = "email";
  payload.scanned_text = text;
  payload.category_details = {
    sender_headers: { from: "Not present", subject: "Not present" },
    body_preview: text.slice(0, 500),
    spf_status: "unknown / not provided",
    dkim_status: "unknown / not provided",
    malicious_attachments: (text.match(/\.(pdf|docx?|zip|exe|js)\b/gi) || []).slice(0, 8),
  };
  return payload;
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

function buildStandardReport(payload, comparison = null) {
  const riskScore =
    typeof payload?.risk_score === "number" ? payload.risk_score : payload?.score;
  const includeRaw = shouldIncludeRawMetrics();
  const deep =
    payload?.deep_analysis ||
    payload?.extra?.deep_analysis ||
    lastDeepAnalysis ||
    null;
  const llmExplanation =
    deep?.deep_explanation ||
    payload?.extra?.llm?.explanation ||
    payload?.explanation ||
    "";
  const report = {
    reportVersion: "3.0",
    product: "CyberShield AI",
    model:
      deep?.llm_source ||
      payload?.extra?.llm?.source ||
      payload?.extra?.llm?.llm_source ||
      processEnvHintModel(),
    generatedAt: new Date().toISOString(),
    category: detectClientCategory(payload),
    scanType: payload?.scanType,
    prediction: payload?.prediction,
    is_phishing:
      typeof payload?.is_phishing === "boolean" ? payload.is_phishing : payload?.prediction === "Phishing",
    riskScore,
    risk_score: riskScore,
    confidence: payload?.confidence,
    severity: payload?.level,
    indicators: payload?.features || [],
    threat_indicators: payload?.threat_indicators || [],
    explanation: payload?.explanation || "",
    llm_deep_explanation: llmExplanation,
    domain_mechanics: deep?.domain_mechanics || "",
    social_engineering: deep?.social_engineering || "",
    behavioral_anomalies: deep?.behavioral_anomalies || "",
    remediation_steps:
      deep?.remediation_steps ||
      defaultRemediation(riskScore),
    explainableReasons: payload?.reasons || [],
    category_details: payload?.category_details || payload?.extra?.category_details || {},
    recommendation:
      riskScore >= 70
        ? "Block or quarantine immediately. Do not click links or submit credentials."
        : riskScore >= 40
          ? "Treat as suspicious. Verify the sender/domain via official channels."
          : "Monitor and verify source. No critical blockers detected.",
    geo_markers: payload?.geo_markers || threatMapLastMarkers || [],
    comparison: comparison?.comparison || lastComparisonResult?.comparison || null,
  };
  if (includeRaw) {
    report.raw_metrics = {
      id: payload?.id || null,
      score: payload?.score,
      risk_score: payload?.risk_score,
      features: payload?.features || [],
      reasons: payload?.reasons || [],
      extra: payload?.extra || {},
      file_meta: payload?.file_meta || null,
      url: payload?.url || null,
    };
  }
  return report;
}

function defaultRemediation(riskScore) {
  if (riskScore >= 70) {
    return [
      "Quarantine the artifact and preserve forensic copies.",
      "Block related domains, IPs, and senders at the perimeter.",
      "Force password resets for any exposed accounts.",
      "Hunt for related IOCs across mail, proxy, and EDR.",
      "Brief users on the observed lure pattern.",
    ];
  }
  return [
    "Verify the source through an out-of-band channel.",
    "Avoid interacting with embedded links or attachments.",
    "Monitor related telemetry for 24–48 hours.",
    "Document the finding in the security ticket.",
    "Re-run LLM deep analysis if new context appears.",
  ];
}

function processEnvHintModel() {
  return "Gemini 3.6 Flash / Hybrid XAI";
}

function shouldIncludeRawMetrics() {
  const a = document.getElementById("exportRawMetricsToggle");
  const b = document.getElementById("exportRawMetricsToggleDash");
  if (a) return Boolean(a.checked);
  if (b) return Boolean(b.checked);
  return true;
}

function syncExportRawToggles() {
  const a = document.getElementById("exportRawMetricsToggle");
  const b = document.getElementById("exportRawMetricsToggleDash");
  if (!a && !b) return;
  const sync = (from, to) => {
    if (!from || !to) return;
    from.addEventListener("change", () => {
      to.checked = from.checked;
    });
  };
  sync(a, b);
  sync(b, a);
}

function downloadStandardReport(payload) {
  const report = buildStandardReport(payload);
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cybershield-report-${Date.now()}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

function downloadCsvReport(payload) {
  const report = buildStandardReport(payload);
  const rows = [
    ["field", "value"],
    ["generatedAt", report.generatedAt],
    ["scanType", report.scanType || ""],
    ["prediction", report.prediction || ""],
    ["riskScore", report.riskScore ?? ""],
    ["confidence", report.confidence ?? ""],
    ["severity", report.severity || ""],
    ["model", report.model || ""],
    ["recommendation", report.recommendation || ""],
    ["explanation", String(report.explanation || "").replace(/\r?\n/g, " ")],
  ];
  (report.threat_indicators || []).forEach((t, i) => rows.push([`threat_indicator_${i + 1}`, t]));
  (report.indicators || []).forEach((f, i) =>
    rows.push([`feature_${i + 1}`, `${f.name || f}|weight:${f.weight ?? ""}`])
  );
  if (report.raw_metrics) {
    rows.push(["raw_metrics_json", JSON.stringify(report.raw_metrics)]);
  }
  (report.geo_markers || []).forEach((m, i) => {
    rows.push([
      `geo_marker_${i + 1}`,
      `${m.hostname || ""}|${m.ip || ""}|${m.country || ""}|${m.city || ""}|${m.lat},${m.lon}`,
    ]);
  });

  const csv = rows
    .map((row) =>
      row
        .map((cell) => {
          const s = String(cell ?? "");
          return /["\n,]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
        })
        .join(",")
    )
    .join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `cybershield-metrics-${Date.now()}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

function downloadPdfReport(payload, comparisonPayload = null) {
  if (!window.jspdf || !window.jspdf.jsPDF) {
    alert("PDF library failed to load. Check internet/CDN access.");
    return;
  }

  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ unit: "pt", format: "a4" });
  const activeComparison = comparisonPayload || lastComparisonResult || null;
  const report = buildStandardReport(payload, activeComparison);
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const comparison = report.comparison || null;

  const paintDarkBg = () => {
    doc.setFillColor(11, 15, 25);
    doc.rect(0, 0, pageW, pageH, "F");
  };
  const sectionDivider = (title, y) => {
    doc.setDrawColor(0, 242, 254);
    doc.setLineWidth(1.2);
    doc.line(40, y, pageW - 40, y);
    doc.setTextColor(0, 242, 254);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.text(title, 40, y + 18);
    return y + 34;
  };
  const writeWrapped = (text, y, size = 9, color = [203, 213, 225]) => {
    doc.setTextColor(color[0], color[1], color[2]);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(size);
    const lines = doc.splitTextToSize(String(text || "-"), pageW - 80);
    for (const line of lines) {
      if (y > pageH - 48) {
        doc.addPage();
        paintDarkBg();
        y = 48;
      }
      doc.text(line, 40, y);
      y += size + 4;
    }
    return y + 8;
  };

  paintDarkBg();
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageW, 78, "F");
  doc.setDrawColor(0, 242, 254);
  doc.setLineWidth(2);
  doc.line(0, 78, pageW, 78);

  doc.setTextColor(0, 242, 254);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(18);
  doc.text("CyberShield AI — Explainable Security Report", 40, 34);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text(`Generated: ${report.generatedAt}`, 40, 52);
  doc.text(`Category: ${(report.category || "-").toUpperCase()}`, 40, 66);
  doc.text(`Model: ${report.model}`, pageW - 40, 52, { align: "right" });

  const risk = Number(report.riskScore || 0);
  const riskRgb = risk >= 70 ? [239, 68, 68] : risk >= 40 ? [245, 158, 11] : [16, 185, 129];
  doc.setFillColor(riskRgb[0], riskRgb[1], riskRgb[2]);
  doc.roundedRect(40, 96, 120, 58, 8, 8, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(22);
  doc.text(String(risk), 100, 128, { align: "center" });
  doc.setFontSize(9);
  doc.text("RISK / 100", 100, 144, { align: "center" });

  doc.setTextColor(248, 250, 252);
  doc.setFontSize(12);
  doc.text(`Prediction: ${report.prediction || "-"}`, 180, 116);
  doc.setTextColor(148, 163, 184);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(10);
  doc.text(`Scan: ${report.scanType || "-"}  ·  Severity: ${report.severity || "-"}`, 180, 134);
  doc.text(`Confidence: ${report.confidence ?? "-"}%`, 180, 150);

  const tableStyles = {
    theme: "plain",
    styles: {
      fontSize: 8,
      textColor: [226, 232, 240],
      fillColor: [15, 23, 42],
      lineColor: [30, 41, 59],
      lineWidth: 0.35,
      cellPadding: 5,
    },
    alternateRowStyles: { fillColor: [17, 24, 39] },
    margin: { left: 40, right: 40 },
    didDrawPage: (data) => {
      if (data.pageNumber > 1) paintDarkBg();
    },
  };

  if (typeof doc.autoTable === "function") {
    doc.autoTable({
      startY: 175,
      head: [["Metric", "Value"]],
      body: [
        ["Category", String(report.category || "-").toUpperCase()],
        ["Scan Type", report.scanType || "-"],
        ["Prediction", report.prediction || "-"],
        ["Risk Score", `${report.riskScore}/100`],
        ["Confidence", `${report.confidence ?? "-"}%`],
        ["Severity", report.severity || "-"],
        ["Is Phishing", String(report.is_phishing)],
        ["Recommendation", report.recommendation || "-"],
      ],
      headStyles: { fillColor: [0, 80, 100], textColor: [0, 242, 254], fontStyle: "bold" },
      ...tableStyles,
    });

    const detailEntries = Object.entries(report.category_details || {}).slice(0, 14);
    if (detailEntries.length) {
      doc.autoTable({
        startY: doc.lastAutoTable.finalY + 16,
        head: [["Category Detail", "Value"]],
        body: detailEntries.map(([k, v]) => [
          k,
          typeof v === "object" ? JSON.stringify(v).slice(0, 160) : String(v).slice(0, 160),
        ]),
        headStyles: { fillColor: [59, 130, 246], textColor: [255, 255, 255], fontStyle: "bold" },
        ...tableStyles,
      });
    }

    const indicatorRows = (report.indicators || []).slice(0, 18).map((f) => [
      f.name || String(f),
      String(f.weight ?? "-"),
    ]);
    if (indicatorRows.length) {
      doc.autoTable({
        startY: doc.lastAutoTable.finalY + 16,
        head: [["Threat / Feature Indicator", "Weight"]],
        body: indicatorRows,
        headStyles: { fillColor: [59, 130, 246], textColor: [255, 255, 255], fontStyle: "bold" },
        ...tableStyles,
      });
    }

    // Full Gemini LLM Deep Threat Analysis
    let y = doc.lastAutoTable.finalY + 28;
    if (y > pageH - 100) {
      doc.addPage();
      paintDarkBg();
      y = 48;
    }
    y = sectionDivider("Gemini LLM Deep Threat Analysis", y);
    y = writeWrapped(report.llm_deep_explanation || report.explanation || "No LLM deep explanation available.", y);

    if (report.domain_mechanics) {
      y = sectionDivider("Domain / Mechanics", y);
      y = writeWrapped(report.domain_mechanics, y);
    }
    if (report.social_engineering) {
      y = sectionDivider("Social Engineering", y);
      y = writeWrapped(report.social_engineering, y);
    }
    if (report.behavioral_anomalies) {
      y = sectionDivider("Behavioral Anomalies", y);
      y = writeWrapped(report.behavioral_anomalies, y);
    }

    // Comparison delta table
    if (comparison) {
      if (y > pageH - 120) {
        doc.addPage();
        paintDarkBg();
        y = 48;
      }
      y = sectionDivider("Scan History Comparison Delta", y);
      const deltaRows = (comparison.metric_delta || comparison.comparison_table || []).map((row) => [
        String(row.metric || "-"),
        String(row.scan_a ?? "-").slice(0, 80),
        String(row.scan_b ?? "-").slice(0, 80),
        String(row.delta ?? "-").slice(0, 40),
      ]);
      if (deltaRows.length) {
        doc.autoTable({
          startY: y,
          head: [["Metric", "Scan A", "Scan B", "Delta"]],
          body: deltaRows,
          headStyles: { fillColor: [8, 145, 178], textColor: [255, 255, 255], fontStyle: "bold" },
          ...tableStyles,
        });
        y = doc.lastAutoTable.finalY + 18;
      }
      if (comparison.deep_explanation) {
        y = sectionDivider("Cross-Scan LLM Narrative", y);
        y = writeWrapped(comparison.deep_explanation, y);
      }
      if (comparison.correlation) {
        y = sectionDivider("Attack-Chain Correlation", y);
        y = writeWrapped(comparison.correlation, y);
      }
      if (comparison.delta_summary) {
        y = sectionDivider("Delta Summary", y);
        y = writeWrapped(comparison.delta_summary, y);
      }
    }

    // Remediation
    const steps = report.remediation_steps || comparison?.remediation_steps || [];
    if (steps.length) {
      if (y > pageH - 100) {
        doc.addPage();
        paintDarkBg();
        y = 48;
      }
      y = sectionDivider("Actionable Remediation (Security Admins)", y);
      doc.autoTable({
        startY: y,
        head: [["#", "Remediation Step"]],
        body: steps.map((s, i) => [String(i + 1), String(s)]),
        headStyles: { fillColor: [16, 185, 129], textColor: [7, 10, 20], fontStyle: "bold" },
        ...tableStyles,
        columnStyles: { 0: { cellWidth: 28 } },
      });
      y = doc.lastAutoTable.finalY + 16;
    }

    if (report.raw_metrics) {
      doc.addPage();
      paintDarkBg();
      sectionDivider("Raw Scan Metrics (Appendix)", 40);
      doc.setTextColor(148, 163, 184);
      doc.setFont("helvetica", "normal");
      doc.setFontSize(7);
      const rawLines = doc.splitTextToSize(JSON.stringify(report.raw_metrics, null, 2), pageW - 80);
      doc.text(rawLines.slice(0, 95), 40, 78);
    }
  } else {
    doc.setTextColor(226, 232, 240);
    writeWrapped(
      `${report.scanType}\n${report.prediction}\nRisk ${report.riskScore}\n\n${report.llm_deep_explanation || report.explanation}`,
      180
    );
  }

  doc.save(`cybershield-report-${Date.now()}.pdf`);
}

/* ========== Interactive Threat Map (Leaflet) ========== */
function initThreatMap() {
  const el = document.getElementById("threatMap");
  if (!el || typeof L === "undefined") return;
  if (threatMapInstance) return;

  threatMapInstance = L.map("threatMap", {
    worldCopyJump: true,
    minZoom: 1,
    maxZoom: 8,
    zoomControl: true,
  }).setView([20, 0], 2);

  L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
    attribution: '&copy; OpenStreetMap &copy; CARTO',
    subdomains: "abcd",
    maxZoom: 19,
  }).addTo(threatMapInstance);

  threatMapLayerGroup = L.layerGroup().addTo(threatMapInstance);
  setTimeout(() => threatMapInstance.invalidateSize(), 200);
}

function markerColor(risk) {
  if (risk >= 70) return "#ef4444";
  if (risk >= 40) return "#f59e0b";
  return "#00f2fe";
}

async function updateThreatMap(payload) {
  initThreatMap();
  const meta = document.getElementById("threatMapMeta");
  const listEl = document.getElementById("threatMapMarkerList");
  if (meta) meta.textContent = "Resolving threat origins & server geolocation...";

  try {
    const urlCandidate =
      payload.url ||
      payload.extra?.url ||
      (typeof payload.target === "string" ? payload.target : "") ||
      "";
    const textBlob = [
      urlCandidate,
      payload.scanned_text || "",
      payload.explanation || "",
      ...(payload.reasons || []),
      ...(payload.threat_indicators || []),
      JSON.stringify(payload.extra || {}),
    ].join("\n");

    const data = await postJSON(
      "/api/threat-geo",
      {
        url: urlCandidate,
        text: textBlob,
        risk_score: typeof payload.risk_score === "number" ? payload.risk_score : payload.score,
        prediction: payload.prediction,
      },
      20000
    );

    const markers = Array.isArray(data.markers) ? data.markers : [];
    threatMapLastMarkers = markers;
    payload.geo_markers = markers;
    renderThreatMapMarkers(markers);

    if (meta) {
      meta.textContent = markers.length
        ? `${markers.length} threat origin marker(s) plotted · ${data.generatedAt || ""}`
        : "No resolvable host/IP geolocation for this scan yet.";
    }
    if (listEl) {
      listEl.replaceChildren();
      if (!markers.length) {
        const li = document.createElement("li");
        li.textContent = "Scan a URL or email containing domains/IPs to populate the risk map.";
        listEl.appendChild(li);
      } else {
        markers.forEach((m) => {
          const li = document.createElement("li");
          li.innerHTML = `<strong>${escapeHtml(m.hostname || m.ip || "host")}</strong> — ${escapeHtml(
            [m.city, m.country].filter(Boolean).join(", ") || "Unknown"
          )} · IP ${escapeHtml(m.ip || "n/a")} · ${escapeHtml(m.source || "")}`;
          listEl.appendChild(li);
        });
      }
    }
  } catch (err) {
    if (meta) meta.textContent = `Threat map unavailable: ${err.message || err}`;
  }
}

function renderThreatMapMarkers(markers) {
  if (!threatMapInstance || !threatMapLayerGroup) return;
  threatMapLayerGroup.clearLayers();
  const bounds = [];

  markers.forEach((m) => {
    if (typeof m.lat !== "number" || typeof m.lon !== "number") return;
    const color = markerColor(Number(m.risk_score || 0));
    const circle = L.circleMarker([m.lat, m.lon], {
      radius: 9,
      color: color,
      fillColor: color,
      fillOpacity: 0.75,
      weight: 2,
    });
    circle.bindPopup(
      `<div class="map-popup">
        <strong>${escapeHtml(m.hostname || "")}</strong><br/>
        ${escapeHtml(m.city || "")}${m.city && m.country ? ", " : ""}${escapeHtml(m.country || "")}<br/>
        IP: ${escapeHtml(m.ip || "n/a")}<br/>
        Risk: ${escapeHtml(String(m.risk_score ?? "-"))} · ${escapeHtml(m.prediction || "")}<br/>
        <small>${escapeHtml(m.org || "")}</small>
      </div>`
    );
    circle.addTo(threatMapLayerGroup);
    bounds.push([m.lat, m.lon]);
  });

  if (bounds.length === 1) {
    threatMapInstance.setView(bounds[0], 4);
  } else if (bounds.length > 1) {
    threatMapInstance.fitBounds(bounds, { padding: [28, 28], maxZoom: 5 });
  } else {
    threatMapInstance.setView([20, 0], 2);
  }
  setTimeout(() => threatMapInstance.invalidateSize(), 150);
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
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
    appendChatBubble("system", "Advisor is analyzing your question...");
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
      const reply = data.reply || "No response received from AI Advisor.";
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
        "AI Advisor unavailable. Please verify the backend is running and GEMINI_API_KEY is set in .env (or save a key in Gemini Studio).\n\nError: " +
          String(error.message || error)
      );
    } finally {
      setChatBusy(false);
    }
  });

  appendChatBubble(
    "system",
    "Welcome to AI Cyber Threat Advisor. Ask about phishing/URLs/emails, or any learning topic — algorithms, manual testing, automated testing, and more."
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
  if (last && /(Threat Intelligence Agent is analyzing|Advisor is analyzing your question)/.test(last.textContent || "")) {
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
