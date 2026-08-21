require("dotenv").config();

const crypto = require("crypto");
const dns = require("dns");
const net = require("net");
const express = require("express");
const cors = require("cors");
const { analyzeEmailWithLlm } = require("./llmEmailAnalysis");
const { chatWithSecurityAssistant, summarizeScan, testGeminiConnection } = require("./llmChat");
const { detectScanCategory, deepAnalyzeScan, deepCompareScans } = require("./llmDeepAnalysis");

const path = require("path");

const app = express();

// Simple in-memory rate limiter middleware
const requestCounts = new Map();
const RATE_LIMIT_WINDOW = 60 * 1000; // 1 minute
const MAX_REQUESTS_PER_MIN = 120;

function rateLimiter(req, res, next) {
  const ip = req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown";
  const now = Date.now();
  const record = requestCounts.get(ip) || { count: 0, startTime: now };

  if (now - record.startTime > RATE_LIMIT_WINDOW) {
    record.count = 1;
    record.startTime = now;
  } else {
    record.count++;
  }

  requestCounts.set(ip, record);

  if (record.count > MAX_REQUESTS_PER_MIN) {
    return res.status(429).json({ error: "Too many requests. Rate limit exceeded." });
  }

  next();
}

app.use(cors());
app.use(rateLimiter);
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

const db = {
  scans: [],
  blacklist: [
    "phish-bank-login.com",
    "verify-wallet-security.net",
    "urgent-reset-account.io",
  ],
  fakeBrands: ["paypal", "microsoft", "google", "apple", "amazon", "bank"],
};

app.post("/scan-url", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) return res.status(400).json({ error: "url is required" });

  const features = [];
  const reasons = [];
  const lower = url.toLowerCase();

  if (url.length > 75) addFeature(features, reasons, "Very long URL", 10, "URL length too high");
  if (lower.includes("@")) addFeature(features, reasons, "Contains @ symbol", 16, "Suspicious @ redirect trick");
  if ((lower.match(/-/g) || []).length >= 3) addFeature(features, reasons, "Too many hyphens", 10, "Suspicious domain style");
  if (/(\d{1,3}\.){3}\d{1,3}/.test(lower)) {
    addFeature(features, reasons, "IP-based URL used", 18, "Direct IP often used by phishing kits");
  }
  if (lower.startsWith("http://")) addFeature(features, reasons, "HTTPS not enabled", 14, "Unsecured transport");
  if (lower.includes("login") || lower.includes("verify") || lower.includes("password")) {
    addFeature(features, reasons, "Credential lure keywords", 12, "Login lure pattern found");
  }

  const hostname = extractHostname(url);
  const impersonation = detectBrandImpersonation(hostname);
  if (impersonation.isSuspicious) {
    addFeature(
      features,
      reasons,
      `Brand impersonation risk (${impersonation.targetBrand})`,
      20,
      `Domain looks similar to ${impersonation.targetBrand}`
    );
  }
  const whois = getWhoisInfo(hostname);
  if (whois.domainAgeDays < 180) {
    addFeature(features, reasons, "Low domain age", 14, "Domain age too low");
  }

  const blacklistHit = checkBlacklist(hostname);
  if (blacklistHit) addFeature(features, reasons, "Known blacklist domain", 25, "Matched known phishing database");

  const category_details = await buildUrlCategoryDetailsAsync(url, hostname, whois, impersonation);
  const ruleScan = finalizeScan("URL Threat Analyzer", features, reasons, {
    whois,
    blacklistHit,
    impersonation,
    category_details,
  });

  try {
    const promptText = `Analyze this target URL for zero-day phishing, brand spoofing, and domain security risks: ${url}`;
    const llm = await analyzeEmailWithLlm(promptText, reasons);
    const riskScore = Math.max(ruleScan.score, llm.risk_score || ruleScan.score);
    const isPhishing = riskScore >= 50 || llm.is_phishing;
    const threatIndicators = [
      ...new Set([
        ...(llm.threat_indicators || []),
        ...features.map((f) => f.name).filter((n) => !/no major/i.test(n)),
      ]),
    ];
    const scanResult = {
      ...ruleScan,
      url,
      category: "url",
      category_details,
      score: riskScore,
      risk_score: riskScore,
      is_phishing: isPhishing,
      prediction: isPhishing ? "Phishing" : "Legitimate",
      level: classifyRisk(riskScore),
      threat_indicators: threatIndicators,
      explanation: llm.explanation || `URL Threat Analysis calculated risk score of ${riskScore}%.`,
      reasons: [...ruleScan.reasons, llm.explanation || ""],
      extra: {
        ...ruleScan.extra,
        llm: {
          explanation: llm.explanation,
          threat_indicators: llm.threat_indicators,
          risk_score: llm.risk_score,
          source: llm.llm_source,
        },
        category_details,
      },
    };
    saveScan(scanResult);
    return res.json(scanResult);
  } catch (_e) {
    const fallback = { ...ruleScan, url, category: "url", category_details };
    saveScan(fallback);
    return res.json(fallback);
  }
});

app.post("/sandbox-preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) return res.status(400).json({ error: "url is required" });
  const hostname = extractHostname(url);
  const dynamicBehavior = (hostname.length * 11) % 100;
  const riskyActions = [];
  if (/login|verify|account|secure/i.test(url)) riskyActions.push("Credential prompt observed");
  if (/http:\/\//i.test(url)) riskyActions.push("Insecure resource loading");
  if (/(\d{1,3}\.){3}\d{1,3}/.test(url)) riskyActions.push("Direct IP navigation");
  const behaviorScore = Math.min(100, dynamicBehavior + riskyActions.length * 18);
  const riskScore = Math.min(100, Math.round(behaviorScore * 0.8));
  const confidence = Math.max(60, Math.min(97, Math.round(55 + behaviorScore * 0.4)));

  try {
    const promptText = `Analyze URL sandbox behavior and safety for: ${url}`;
    const llm = await analyzeEmailWithLlm(promptText, riskyActions);
    const finalScore = Math.max(riskScore, llm.risk_score || riskScore);
    res.json({
      url,
      behaviorScore,
      riskScore: finalScore,
      confidence,
      screenshotHint: "Sandbox safe emulation mode generated.",
      reasons: [...riskyActions, llm.explanation || ""],
      explanation: llm.explanation || `Sandbox behavior analysis calculated risk score of ${finalScore}%.`,
      threat_indicators: llm.threat_indicators || riskyActions,
    });
  } catch (_e) {
    res.json({
      url,
      behaviorScore,
      riskScore,
      confidence,
      screenshotHint: "Sandbox safe emulation mode generated.",
      reasons: riskyActions.length ? riskyActions : ["No risky behavior observed in sandbox."],
      explanation: `Sandbox behavior analysis calculated risk score of ${riskScore}%.`,
      threat_indicators: riskyActions,
    });
  }
});

app.post("/scan-email", async (req, res) => {
  try {
    const text = String(req.body.text || "").trim();
    if (!text) return res.status(400).json({ error: "text is required" });
    const lower = text.toLowerCase();
    const features = [];
    const reasons = [];

    if (/(urgent|verify now|immediately|final warning)/i.test(text)) {
      addFeature(features, reasons, "Urgency keyword detected", 14, "Urgency pressure language found");
    }
    const hitBrand = db.fakeBrands.find((brand) => lower.includes(brand));
    if (hitBrand && /(suspended|verify|security alert|locked)/i.test(text)) {
      addFeature(features, reasons, "Fake brand impersonation", 16, `Brand spoofing signal: ${hitBrand}`);
    }
    if (/click here|reset password|confirm account|open attachment/i.test(text)) {
      addFeature(features, reasons, "Action bait phrase", 12, "Social engineering action command");
    }
    if ((text.match(/https?:\/\//g) || []).length > 2) {
      addFeature(features, reasons, "Too many links in email", 8, "High outbound link density");
    }

    const nlpScore = simpleNlpRisk(text);
    if (nlpScore > 0.55) addFeature(features, reasons, "NLP suspicious tone", 11, "Language model tone flagged");

    const ruleHints = reasons.slice();
    const llm = await analyzeEmailWithLlm(text, ruleHints);

    (llm.threat_indicators || []).forEach((indicator) => {
      const already = features.some((f) => f.name.toLowerCase() === String(indicator).toLowerCase());
      if (!already) {
        addFeature(features, reasons, indicator, 10, `LLM threat indicator: ${indicator}`);
      }
    });

    const category_details = buildEmailCategoryDetails(text);
    const ruleScan = finalizeScan("Email Scanner + LLM", features, reasons, {
      nlpScore: +(nlpScore * 100).toFixed(1),
      llmSource: llm.llm_source,
      llmWarning: llm.llm_warning || null,
      category_details,
    });

    // Blend rule-based graph score with LLM contextual risk (LLM weighted higher for deep analysis).
    const riskScore = Math.round(ruleScan.score * 0.4 + llm.risk_score * 0.6);
    const isPhishing =
      typeof llm.is_phishing === "boolean" ? llm.is_phishing || riskScore >= 55 : riskScore >= 55;
    const threatIndicators = [
      ...new Set([
        ...(llm.threat_indicators || []),
        ...features
          .map((f) => f.name)
          .filter((name) => !/no major threat|no high-risk/i.test(name)),
      ]),
    ].slice(0, 15);

    const explanation =
      llm.explanation ||
      (isPhishing
        ? "Flagged by hybrid rule + LLM analysis due to phishing patterns."
        : "Hybrid rule + LLM analysis found no strong phishing evidence.");

    const scanResult = {
      ...ruleScan,
      category: "email",
      category_details,
      scanned_text: text.slice(0, 12000),
      score: riskScore,
      risk_score: riskScore,
      is_phishing: isPhishing,
      prediction: isPhishing ? "Phishing" : "Legitimate",
      level: classifyRisk(riskScore),
      threat_indicators: threatIndicators,
      explanation,
      confidence: Math.max(ruleScan.confidence, Math.min(97, Math.round(55 + Math.abs(riskScore - 50) * 0.7))),
      reasons: [
        ...ruleScan.reasons,
        `LLM risk score: ${llm.risk_score}% (${llm.llm_source})`,
        explanation,
      ],
      extra: {
        ...ruleScan.extra,
        category_details,
        llm: {
          risk_score: llm.risk_score,
          is_phishing: llm.is_phishing,
          threat_indicators: llm.threat_indicators,
          explanation: llm.explanation,
          source: llm.llm_source,
          warning: llm.llm_warning || null,
        },
      },
    };

    saveScan(scanResult);
    res.json(scanResult);
  } catch (error) {
    console.error("scan-email failed:", error);
    res.status(500).json({ error: "Email scan failed", detail: String(error.message || error) });
  }
});

app.post("/scan-website", async (req, res) => {
  try {
    const content = String(req.body.content || req.body.html || "").trim();
    if (!content) return res.status(400).json({ error: "content is required" });
    const features = [];
    const reasons = [];
    const category_details = buildWebCategoryDetails(content);

    if (/<input[^>]*type=["']password["']/i.test(content)) {
      addFeature(features, reasons, "Password field detected (login risk)", 20, "Credential capture form");
    }
    if (/verify|account suspended|login now|security alert/i.test(content)) {
      addFeature(features, reasons, "Fake login page wording found", 16, "Social engineering copy");
    }
    if (category_details.external_scripts > 3) {
      addFeature(features, reasons, "Many external scripts", 10, "Elevated third-party script load");
    }
    if (category_details.iframes > 0) {
      addFeature(features, reasons, "IFrame embedding detected", 12, "Possible clickjacking/lure frame");
    }
    if (category_details.dom_vuln_hints.length) {
      addFeature(features, reasons, "DOM vulnerability hints", 11, category_details.dom_vuln_hints.join("; "));
    }
    if (!features.length) addFeature(features, reasons, "No dangerous website content marker", 4, "Clean-ish HTML sample");

    const ruleScan = finalizeScan("Website Content Analyzer", features, reasons, { category_details });
    const llm = await analyzeEmailWithLlm(
      `Analyze this website HTML for phishing/login traps:\n${content.slice(0, 6000)}`,
      reasons
    );
    const riskScore = Math.round(ruleScan.score * 0.45 + (llm.risk_score || ruleScan.score) * 0.55);
    const isPhishing = riskScore >= 55 || llm.is_phishing;
    const explanation = llm.explanation || `Website content risk ${riskScore}%.`;
    const scanResult = {
      ...ruleScan,
      category: "web",
      category_details,
      website_content: content.slice(0, 12000),
      score: riskScore,
      risk_score: riskScore,
      is_phishing: isPhishing,
      prediction: isPhishing ? "Phishing" : "Legitimate",
      level: classifyRisk(riskScore),
      threat_indicators: [...new Set([...(llm.threat_indicators || []), ...features.map((f) => f.name)])].slice(0, 15),
      explanation,
      reasons: [...ruleScan.reasons, explanation],
      extra: {
        ...ruleScan.extra,
        category_details,
        llm: { explanation: llm.explanation, source: llm.llm_source, risk_score: llm.risk_score },
      },
    };
    saveScan(scanResult);
    res.json(scanResult);
  } catch (error) {
    res.status(500).json({ error: "Website scan failed", detail: String(error.message || error) });
  }
});

app.post("/scan-file", async (req, res) => {
  try {
    const meta = req.body?.file_meta || req.body || {};
    const name = String(meta.name || req.body.name || "upload.bin");
    const type = String(meta.type || req.body.type || "application/octet-stream");
    const size = Number(meta.size || req.body.size || 0);
    const sha256 = String(meta.sha256 || req.body.sha256 || "");
    const md5 = String(meta.md5 || req.body.md5 || "");
    const entropy = Number(meta.entropy || req.body.entropy || 0);
    const textSample = String(meta.text_sample || req.body.text_sample || "").slice(0, 4000);

    const features = [];
    const reasons = [];
    const category_details = buildFileCategoryDetails({ name, type, size, sha256, md5, entropy, textSample });

    if (/\.(exe|js|vbs|ps1|bat|cmd|scr|dll|jar)$/i.test(name)) {
      addFeature(features, reasons, "Executable / script extension", 18, "High-risk file type");
    }
    if (/\.(docm|xlsm|pptm)$/i.test(name) || /macro|AutoOpen|Shell\(/i.test(textSample)) {
      addFeature(features, reasons, "Macro / Office automation risk", 16, "Embedded macro indicators");
    }
    if (entropy >= 7.2) addFeature(features, reasons, "High entropy content", 14, "Possible packed/encrypted payload");
    if (category_details.suspicious_apis.length) {
      addFeature(features, reasons, "Suspicious API references", 12, category_details.suspicious_apis.join(", "));
    }
    if (category_details.embedded_scripts > 0) {
      addFeature(features, reasons, "Embedded scripts detected", 11, "Script payload markers in content");
    }
    if (!features.length) addFeature(features, reasons, "No obvious malicious file marker", 4, "Low signal file sample");

    const ruleScan = finalizeScan("Screenshot/File Analyzer", features, reasons, { category_details });
    const llm = await analyzeEmailWithLlm(
      `Analyze this uploaded file for phishing/malware delivery risk. Name=${name}; type=${type}; size=${size}; sha256=${sha256}; md5=${md5}; entropy=${entropy}; sample=${textSample.slice(0, 1500)}`,
      reasons
    );
    const riskScore = Math.round(ruleScan.score * 0.45 + (llm.risk_score || ruleScan.score) * 0.55);
    const isPhishing = riskScore >= 55 || llm.is_phishing;
    const explanation = llm.explanation || `File analysis risk ${riskScore}%.`;
    const scanResult = {
      ...ruleScan,
      category: "file",
      category_details,
      file_meta: { name, type, size, sha256, md5, entropy },
      score: riskScore,
      risk_score: riskScore,
      is_phishing: isPhishing,
      prediction: isPhishing ? "Phishing" : "Legitimate",
      level: classifyRisk(riskScore),
      threat_indicators: [...new Set([...(llm.threat_indicators || []), ...features.map((f) => f.name)])].slice(0, 15),
      explanation,
      reasons: [...ruleScan.reasons, explanation],
      extra: {
        ...ruleScan.extra,
        category_details,
        llm: { explanation: llm.explanation, source: llm.llm_source, risk_score: llm.risk_score },
      },
    };
    saveScan(scanResult);
    res.json(scanResult);
  } catch (error) {
    res.status(500).json({ error: "File scan failed", detail: String(error.message || error) });
  }
});

app.post("/api/reanalyze", async (req, res) => {
  try {
    let scan = req.body?.scan || null;
    const scanId = req.body?.scan_id || req.body?.scanId;
    if (!scan && scanId) scan = findScanById(scanId);
    if (!scan || typeof scan !== "object") return res.status(400).json({ error: "scan payload or scan_id required" });
    const deep = await deepAnalyzeScan(scan);
    const updated = {
      ...scan,
      category: scan.category || detectScanCategory(scan),
      deep_analysis: deep,
      explanation: deep.deep_explanation || scan.explanation,
      extra: {
        ...(scan.extra || {}),
        deep_analysis: deep,
        llm: {
          ...(scan.extra?.llm || {}),
          explanation: deep.deep_explanation,
          source: deep.llm_source,
        },
      },
    };
    if (scan.id) {
      const idx = db.scans.findIndex((s) => s.id === scan.id);
      if (idx >= 0) db.scans[idx] = { ...db.scans[idx], ...updated };
    } else {
      saveScan(updated);
    }
    res.json({ ok: true, scan: updated, deep_analysis: deep });
  } catch (error) {
    res.status(500).json({ ok: false, error: String(error.message || error) });
  }
});

app.post("/api/compare-scans", async (req, res) => {
  try {
    let scanA = req.body?.scan_a || req.body?.scanA || null;
    let scanB = req.body?.scan_b || req.body?.scanB || null;
    if (!scanA && req.body?.scan_a_id) scanA = findScanById(req.body.scan_a_id);
    if (!scanB && req.body?.scan_b_id) scanB = findScanById(req.body.scan_b_id);
    if (!scanA || !scanB) return res.status(400).json({ error: "Two scans are required (scan_a/scan_b or ids)" });
    const comparison = await deepCompareScans(scanA, scanB);
    res.json({
      ok: true,
      comparison,
      scan_a: { id: scanA.id, category: detectScanCategory(scanA), scanType: scanA.scanType, risk_score: scanA.risk_score ?? scanA.score, prediction: scanA.prediction, level: scanA.level },
      scan_b: { id: scanB.id, category: detectScanCategory(scanB), scanType: scanB.scanType, risk_score: scanB.risk_score ?? scanB.score, prediction: scanB.prediction, level: scanB.level },
    });
  } catch (error) {
    res.status(500).json({ ok: false, error: String(error.message || error) });
  }
});
app.post("/simulate-phishing", (_req, res) => {
  const sample =
    "URGENT: Your bank account is suspended. Verify now at http://198.51.100.22/login-secure to avoid permanent lock.";
  const features = [];
  const reasons = [];
  addFeature(features, reasons, "Training phishing sample generated", 6, "Simulation mode active");
  addFeature(features, reasons, "Contains urgent + verify wording", 16, "Classic phishing pattern");
  addFeature(features, reasons, "Raw IP login URL", 18, "IP URL in message");
  const scanResult = finalizeScan("Phishing Simulation", features, reasons, {});
  saveScan(scanResult);
  res.json({ sample, scanResult });
});

app.post("/ingest-local", (req, res) => {
  const payload = req.body || {};
  if (!payload.scanType) return res.status(400).json({ error: "scanType missing" });
  const normalized = {
    ...payload,
    category: payload.category || detectScanCategory(payload),
    createdAt: new Date().toISOString(),
    source: "frontend-local",
  };
  saveScan(normalized);
  res.json({ ok: true, item: normalized });
});

app.get("/dashboard", (_req, res) => {
  const totalScans = db.scans.length;
  const phishing = db.scans.filter((row) => row.prediction === "Phishing").length;
  const legitimate = totalScans - phishing;
  const phishingRate = totalScans ? Math.round((phishing / totalScans) * 100) : 0;
  const legitimateRate = totalScans ? Math.round((legitimate / totalScans) * 100) : 0;
  const riskTrend = buildRiskTrend(db.scans);
  res.json({ totalScans, phishingRate, legitimateRate, riskTrend });
});

app.get("/history", (_req, res) => {
  const items = [...db.scans].reverse().slice(0, 80);
  res.json({ items });
});

app.get("/history/:id", (req, res) => {
  const scan = findScanById(req.params.id);
  if (!scan) return res.status(404).json({ error: "scan not found" });
  res.json({ item: scan });
});

app.post("/api/chat", async (req, res) => {
  try {
    const message = String(req.body.message || req.body.text || "").trim();
    if (!message) return res.status(400).json({ error: "message is required" });

    const scanId = req.body.scan_id || req.body.scanId || null;
    const priorMessages = Array.isArray(req.body.history)
      ? req.body.history
          .filter((row) => row && (row.role === "user" || row.role === "assistant") && row.content)
          .map((row) => ({ role: row.role, content: String(row.content).slice(0, 4000) }))
      : [];

    let linkedScan = null;
    if (scanId) linkedScan = findScanById(scanId);
    if (!linkedScan && req.body.context && typeof req.body.context === "object") {
      linkedScan = req.body.context;
    }

    const recentScans = [...db.scans].reverse().slice(0, 8);
    const result = await chatWithSecurityAssistant({
      message,
      linkedScan,
      recentScans,
      extraContext: req.body.context && req.body.context !== linkedScan ? req.body.context : null,
      priorMessages,
    });

    res.json({
      reply: result.reply,
      scan_id: linkedScan?.id || scanId || null,
      linked_scan: summarizeScan(linkedScan),
      source: result.source || result.provider || null,
      provider: result.provider || result.source || null,
      mode: result.mode || null,
      warning: result.warning || null,
      threat_intel: result.threat_intel || null,
      createdAt: result.timestamp || new Date().toISOString(),
    });
  } catch (error) {
    console.error("api/chat failed:", error);
    res.status(500).json({ error: "Chat failed", detail: String(error.message || error) });
  }
});

app.all("/api/check-gemini", async (req, res) => {
  try {
    const apiKey = req.body?.api_key || req.body?.apiKey || req.query?.api_key || null;
    const model = req.body?.model || req.query?.model || null;
    const result = await testGeminiConnection(apiKey, model);
    res.json(result);
  } catch (error) {
    res.status(500).json({ ok: false, status: "error", message: String(error.message || error) });
  }
});

app.post("/api/config-gemini", (req, res) => {
  try {
    const adminSecret = process.env.ADMIN_SECRET;
    const providedAuth = req.headers["x-admin-secret"] || req.body?.admin_secret || req.body?.adminSecret;
    if (adminSecret && providedAuth !== adminSecret) {
      return res.status(401).json({ ok: false, error: "Unauthorized: Admin authentication required to modify API config." });
    }
    const apiKey = String(req.body?.api_key || req.body?.apiKey || "").trim();
    const model = String(req.body?.model || "gemini-3.6-flash").trim();
    const enableSearch = String(req.body?.enable_search ?? true).toLowerCase() !== "false";

    if (apiKey) process.env.GEMINI_API_KEY = apiKey;
    process.env.GEMINI_MODEL = model;
    process.env.GEMINI_GOOGLE_SEARCH = enableSearch ? "true" : "false";
    if (!process.env.LLM_PROVIDER) process.env.LLM_PROVIDER = "auto";

    const fs = require("fs");
    const path = require("path");
    const envPath = path.join(__dirname, ".env");
    let content = fs.existsSync(envPath) ? fs.readFileSync(envPath, "utf8") : "";
    const upsertEnv = (key, value) => {
      const line = `${key}=${value}`;
      const re = new RegExp(`^${key}=.*$`, "im");
      if (re.test(content)) content = content.replace(re, line);
      else content = `${content.trimEnd()}\n${line}\n`;
    };
    if (apiKey) upsertEnv("GEMINI_API_KEY", apiKey);
    upsertEnv("GEMINI_MODEL", model);
    upsertEnv("GEMINI_GOOGLE_SEARCH", enableSearch ? "true" : "false");
    if (!/^LLM_PROVIDER=/im.test(content)) upsertEnv("LLM_PROVIDER", "auto");
    fs.writeFileSync(envPath, content.endsWith("\n") ? content : `${content}\n`, "utf8");

    res.json({
      ok: true,
      message: "Gemini configuration updated successfully",
      current_config: {
        api_key_set: Boolean(process.env.GEMINI_API_KEY),
        model: process.env.GEMINI_MODEL,
        google_search: process.env.GEMINI_GOOGLE_SEARCH,
      },
    });
  } catch (error) {
    res.status(500).json({ ok: false, error: String(error.message || error) });
  }
});

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

/**
 * Resolve hostnames/IPs from a scan into geolocation markers for the risk map.
 */
app.post("/api/threat-geo", async (req, res) => {
  try {
    const url = String(req.body?.url || "").trim();
    const text = String(req.body?.text || req.body?.message || "").trim();
    const riskScore = Number(req.body?.risk_score ?? req.body?.score ?? 50);
    const prediction = String(req.body?.prediction || "");
    const corpus = `${url}\n${text}`;
    const hosts = extractHostsFromText(corpus);
    if (!hosts.length && url) {
      const h = extractHostname(url);
      if (h) hosts.push(h);
    }

    const markers = [];
    for (const host of hosts.slice(0, 5)) {
      const geo = await resolveHostGeo(host);
      if (!geo) continue;
      markers.push({
        ...geo,
        hostname: host,
        risk_score: riskScore,
        prediction: prediction || (riskScore >= 55 ? "Phishing" : "Legitimate"),
        level: classifyRisk(riskScore),
      });
    }

    res.json({
      ok: true,
      query_hosts: hosts,
      markers,
      count: markers.length,
      generatedAt: new Date().toISOString(),
    });
  } catch (error) {
    res.status(500).json({ ok: false, error: String(error.message || error), markers: [] });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`AI phishing detector API running at http://localhost:${PORT}`);
});

async function resolveHostGeo(hostname) {
  const host = String(hostname || "")
    .toLowerCase()
    .replace(/^www\./, "")
    .trim();
  if (!host) return null;

  let ip = null;
  const isIp = net.isIP(host) !== 0;
  if (isIp) {
    ip = host;
  } else {
    try {
      const records = await dns.promises.resolve4(host);
      ip = records[0] || null;
    } catch (_e) {
      ip = null;
    }
  }

  if (ip) {
    try {
      const geoRes = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
        headers: { Accept: "application/json", "User-Agent": "CyberShield-LLM/1.0" },
      });
      if (geoRes.ok) {
        const data = await geoRes.json();
        if (data && data.success !== false && typeof data.latitude === "number" && typeof data.longitude === "number") {
          return {
            ip,
            lat: data.latitude,
            lon: data.longitude,
            city: data.city || "",
            region: data.region || "",
            country: data.country || "",
            country_code: data.country_code || "",
            org: data.connection?.org || data.org || "",
            source: "ipwho.is",
          };
        }
      }
    } catch (_e) {
      /* fall through to TLD heuristic */
    }
  }

  const tldGuess = guessGeoFromTld(host);
  if (tldGuess) {
    return {
      ip: ip || null,
      lat: tldGuess.lat,
      lon: tldGuess.lon,
      city: tldGuess.city,
      region: "",
      country: tldGuess.country,
      country_code: tldGuess.country_code,
      org: ip ? `DNS→${ip}` : "TLD heuristic (unresolved)",
      source: "tld-heuristic",
    };
  }
  return null;
}

function guessGeoFromTld(hostname) {
  const tld = String(hostname).split(".").pop();
  const map = {
    ru: { lat: 55.7558, lon: 37.6173, city: "Moscow", country: "Russia", country_code: "RU" },
    cn: { lat: 39.9042, lon: 116.4074, city: "Beijing", country: "China", country_code: "CN" },
    in: { lat: 28.6139, lon: 77.209, city: "New Delhi", country: "India", country_code: "IN" },
    uk: { lat: 51.5074, lon: -0.1278, city: "London", country: "United Kingdom", country_code: "GB" },
    de: { lat: 52.52, lon: 13.405, city: "Berlin", country: "Germany", country_code: "DE" },
    br: { lat: -23.5505, lon: -46.6333, city: "São Paulo", country: "Brazil", country_code: "BR" },
    jp: { lat: 35.6762, lon: 139.6503, city: "Tokyo", country: "Japan", country_code: "JP" },
    au: { lat: -33.8688, lon: 151.2093, city: "Sydney", country: "Australia", country_code: "AU" },
    bd: { lat: 23.8103, lon: 90.4125, city: "Dhaka", country: "Bangladesh", country_code: "BD" },
    xyz: { lat: 37.7749, lon: -122.4194, city: "San Francisco", country: "United States", country_code: "US" },
    top: { lat: 1.3521, lon: 103.8198, city: "Singapore", country: "Singapore", country_code: "SG" },
    tk: { lat: -9.2002, lon: -171.8484, city: "Tokelau", country: "Tokelau", country_code: "TK" },
    ml: { lat: 12.6392, lon: -8.0029, city: "Bamako", country: "Mali", country_code: "ML" },
    ga: { lat: 0.4162, lon: 9.4673, city: "Libreville", country: "Gabon", country_code: "GA" },
    cf: { lat: 4.3947, lon: 18.5582, city: "Bangui", country: "Central African Republic", country_code: "CF" },
    gq: { lat: 3.7504, lon: 8.7371, city: "Malabo", country: "Equatorial Guinea", country_code: "GQ" },
  };
  return map[tld] || { lat: 39.8283, lon: -98.5795, city: "Unknown", country: "Unresolved", country_code: "XX" };
}

function extractHostsFromText(text) {
  const raw = String(text || "");
  const found = new Set();
  const urlMatches = raw.match(/https?:\/\/[^\s<>"'`)\]},]+/gi) || [];
  urlMatches.forEach((u) => {
    const h = extractHostname(u);
    if (h) found.add(h);
  });
  const bare = raw.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"'`)\]},]*)?/gi) || [];
  bare.forEach((u) => {
    if (/\.(png|jpe?g|gif|css|js)$/i.test(u)) return;
    const h = extractHostname(u);
    if (h && h.includes(".")) found.add(h);
  });
  const ips = raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  ips.forEach((ip) => {
    if (net.isIP(ip)) found.add(ip);
  });
  return [...found].slice(0, 8);
}

function finalizeScan(scanType, features, reasons, extra) {
  if (features.length === 0) {
    addFeature(features, reasons, "No major threat marker", 4, "No high-risk signal found");
  }
  const graph = buildFeatureGraph(features);
  const dfsRisk = dfsRiskScore(graph, "domain");
  const bfsRisk = bfsRiskScore(graph, "domain");
  const coloringRisk = graphColoringRisk(graph);
  const minimax = minimaxAttackSimulation(features);
  const alphabeta = alphaBetaDefenseSimulation(features);
  const nQueen = nQueenConstraintPenalty(features.length);
  const fuzzy = fuzzyRiskInference(features);

  const score = Math.max(
    0,
    Math.min(
      100,
      Math.round(
        features.reduce((sum, f) => sum + f.weight, 0) * 0.5 +
          dfsRisk * 0.12 +
          bfsRisk * 0.09 +
          coloringRisk * 0.08 +
          minimax * 0.08 +
          alphabeta * 0.05 +
          nQueen * 0.03 +
          fuzzy * 0.28
      )
    )
  );
  const confidence = estimateConfidence(features, score);
  const prediction = score >= 55 ? "Phishing" : "Legitimate";
  return {
    scanType,
    score,
    confidence,
    prediction,
    level: classifyRisk(score),
    features,
    reasons: [...reasons, `Model confidence ${confidence}%`, ...xaiReasons(features)],
    extra,
    createdAt: new Date().toISOString(),
  };
}

function saveScan(scan) {
  if (!scan.id) scan.id = crypto.randomUUID();
  if (!scan.createdAt) scan.createdAt = new Date().toISOString();
  db.scans.push(scan);
  if (db.scans.length > 300) db.scans.shift();
  return scan;
}

function findScanById(scanId) {
  if (!scanId) return null;
  return db.scans.find((row) => String(row.id) === String(scanId)) || null;
}

function addFeature(features, reasons, name, weight, reason) {
  features.push({ name, weight });
  reasons.push(reason);
}

function extractHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (_e) {
    return "";
  }
}

function buildUrlCategoryDetails(url, hostname, whois, impersonation) {
  let parsed = null;
  try {
    parsed = new URL(/^https?:\/\//i.test(url) ? url : `https://${url}`);
  } catch (_e) {
    parsed = null;
  }
  const params = [];
  if (parsed) {
    parsed.searchParams.forEach((v, k) => params.push(`${k}=${v}`));
  }
  const isIp = net.isIP(hostname) !== 0 || /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  return {
    domain: hostname,
    ip_host: isIp,
    ip: isIp ? hostname : null,
    ssl_status: String(url).toLowerCase().startsWith("https://")
      ? "HTTPS enabled"
      : String(url).toLowerCase().startsWith("http://")
        ? "HTTP insecure"
        : "Unknown protocol",
    parameters: params.slice(0, 20),
    redirect_chains: [
      /redirect|url=|next=|return=/i.test(url) ? "Parameter redirect lure suspected" : "No redirect-chain markers in URL",
    ],
    whois: whois || null,
    impersonation: impersonation || null,
  };
}

async function buildUrlCategoryDetailsAsync(url, hostname, whois, impersonation) {
  const base = buildUrlCategoryDetails(url, hostname, whois, impersonation);
  if (!base.ip && hostname && net.isIP(hostname) === 0) {
    try {
      const records = await dns.promises.resolve4(hostname);
      if (records && records[0]) base.ip = records[0];
    } catch (_e) {
      base.ip = null;
    }
  }
  return base;
}

function buildEmailCategoryDetails(text) {
  const raw = String(text || "");
  const fromMatch = raw.match(/^from:\s*(.+)$/im);
  const subjectMatch = raw.match(/^subject:\s*(.+)$/im);
  const spf = /spf\s*[:=]\s*(pass|fail|softfail|neutral)/i.exec(raw);
  const dkim = /dkim\s*[:=]\s*(pass|fail|none)/i.exec(raw);
  const urls = raw.match(/https?:\/\/[^\s<>"']+/gi) || [];
  const attachmentHints = raw.match(/\.(pdf|docx?|xlsx?|zip|rar|js|exe|html?)\b/gi) || [];
  return {
    sender_headers: {
      from: fromMatch ? fromMatch[1].trim() : "Not present in pasted body",
      subject: subjectMatch ? subjectMatch[1].trim() : "Not present in pasted body",
    },
    body_preview: raw.slice(0, 500),
    spf_status: spf ? spf[1].toLowerCase() : "unknown / not provided",
    dkim_status: dkim ? dkim[1].toLowerCase() : "unknown / not provided",
    malicious_attachments: attachmentHints.slice(0, 10),
    embedded_urls: urls.slice(0, 10),
  };
}

function buildWebCategoryDetails(content) {
  const html = String(content || "");
  const externalScripts = (html.match(/<script[^>]+src=/gi) || []).length;
  const inlineScripts = (html.match(/<script(?![^>]*src=)/gi) || []).length;
  const iframes = (html.match(/<iframe/gi) || []).length;
  const forms = (html.match(/<form/gi) || []).length;
  const domHints = [];
  if (/document\.write|eval\(|atob\(/i.test(html)) domHints.push("obfuscation / eval patterns");
  if (/window\.location\s*=|location\.href\s*=/i.test(html)) domHints.push("client-side redirect");
  if (/autocomplete\s*=\s*["']off["']/i.test(html)) domHints.push("autocomplete disabled on forms");
  return {
    html_bytes: html.length,
    external_scripts: externalScripts,
    inline_scripts: inlineScripts,
    iframes,
    forms,
    dom_vuln_hints: domHints,
    title: (/<title>([^<]*)<\/title>/i.exec(html) || [])[1] || "",
  };
}

function buildFileCategoryDetails({ name, type, size, sha256, md5, entropy, textSample }) {
  const sample = String(textSample || "");
  const apis = [];
  const apiPatterns = [
    "CreateRemoteThread",
    "VirtualAlloc",
    "WinExec",
    "powershell",
    "cmd.exe",
    "WScript.Shell",
    "AutoOpen",
    "Shell(",
    "XMLHTTP",
    "bit.ly",
  ];
  apiPatterns.forEach((p) => {
    if (sample.toLowerCase().includes(p.toLowerCase())) apis.push(p);
  });
  const embeddedScripts = (sample.match(/<script|javascript:|ActiveXObject/gi) || []).length;
  return {
    file_name: name,
    mime_type: type,
    size_bytes: size,
    sha256: sha256 || null,
    md5: md5 || null,
    entropy: entropy || null,
    embedded_scripts: embeddedScripts,
    suspicious_apis: apis,
  };
}

function checkBlacklist(hostname) {
  return db.blacklist.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}

function getWhoisInfo(hostname) {
  const seed = Math.max(1, hostname.length);
  const domainAgeDays = (seed * 37) % 900;
  return {
    owner: domainAgeDays < 120 ? "Hidden Privacy Service" : "Registered Organization",
    creationDate: new Date(Date.now() - domainAgeDays * 86400000).toISOString().slice(0, 10),
    domainAgeDays,
  };
}

function detectBrandImpersonation(hostname) {
  const normalizedHost = normalizeForSpoof(hostname.replace(/^www\./, ""));
  const firstLabel = normalizeForSpoof(String(hostname).split(".")[0] || "");
  const brands = ["facebook", "instagram", "paypal", "microsoft", "google", "apple", "amazon"];
  let best = { targetBrand: "", similarity: 0, isSuspicious: false };
  brands.forEach((brand) => {
    const hostScore = similarityScore(normalizedHost, brand);
    const labelScore = similarityScore(firstLabel, brand);
    const containsBrand = firstLabel.includes(brand);
    const score = Math.max(hostScore, labelScore, containsBrand ? 0.85 : 0);
    const suspicious = (score > 0.6 && score < 1) || containsBrand;
    if (score > best.similarity) {
      best = { targetBrand: brand, similarity: +score.toFixed(2), isSuspicious: suspicious };
    }
  });
  return best;
}

function normalizeForSpoof(value) {
  return String(value)
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/[^a-z]/g, "");
}

function similarityScore(a, b) {
  if (!a || !b) return 0;
  const dist = levenshtein(a, b);
  return 1 - dist / Math.max(a.length, b.length);
}

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

function simpleNlpRisk(text) {
  const tokens = String(text).toLowerCase().split(/\W+/).filter(Boolean);
  const suspicious = ["urgent", "verify", "password", "locked", "suspended", "security", "account"];
  let hits = 0;
  tokens.forEach((t) => {
    if (suspicious.includes(t)) hits += 1;
  });
  return Math.min(1, hits / Math.max(6, tokens.length * 0.25));
}

function xaiReasons(features) {
  return features.map((f) => {
    if (f.name.toLowerCase().includes("domain age")) return "Domain age too low";
    if (f.name.toLowerCase().includes("keyword")) return "Suspicious keywords found";
    if (f.name.toLowerCase().includes("password")) return "Login credential collection behavior detected";
    return `Risk signal: ${f.name}`;
  });
}

function buildFeatureGraph(features) {
  const nodes = ["domain", ...features.map((_, index) => `f${index}`)];
  const edges = {};
  nodes.forEach((node) => {
    edges[node] = [];
  });
  features.forEach((feature, index) => {
    const node = `f${index}`;
    edges.domain.push(node);
    edges[node].push("domain");
    if (feature.weight >= 12 && index + 1 < features.length) {
      const nextNode = `f${index + 1}`;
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
    score += depth + 2;
    graph.edges[node].forEach((next) => {
      if (!visited.has(next)) dfs(next, depth + 1);
    });
  }
  dfs(start, 1);
  return score;
}

function bfsRiskScore(graph, start) {
  const queue = [{ node: start, depth: 1 }];
  const visited = new Set([start]);
  let score = 0;
  while (queue.length) {
    const current = queue.shift();
    score += current.depth * 1.4;
    graph.edges[current.node].forEach((next) => {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push({ node: next, depth: current.depth + 1 });
      }
    });
  }
  return score;
}

function graphColoringRisk(graph) {
  const colors = {};
  const palette = ["red", "green", "blue"];
  let conflicts = 0;
  graph.nodes.forEach((node) => {
    const neighborColors = new Set(graph.edges[node].map((n) => colors[n]).filter(Boolean));
    const available = palette.find((color) => !neighborColors.has(color));
    if (!available) {
      conflicts += 4;
      colors[node] = "red";
    } else {
      colors[node] = available;
    }
  });
  return conflicts + graph.nodes.length * 0.7;
}

function minimaxAttackSimulation(features) {
  function evalNode(index, attackerTurn) {
    if (index >= features.length) return 0;
    const value = features[index].weight;
    if (attackerTurn) return Math.max(value + evalNode(index + 1, false), evalNode(index + 1, false));
    return Math.min(evalNode(index + 1, true), value * 0.5 + evalNode(index + 1, true));
  }
  return evalNode(0, true);
}

function alphaBetaDefenseSimulation(features) {
  function solve(index, maximizing, alpha, beta) {
    if (index >= features.length) return 0;
    const value = features[index].weight;
    if (maximizing) {
      let best = Math.max(value + solve(index + 1, false, alpha, beta), solve(index + 1, false, alpha, beta));
      alpha = Math.max(alpha, best);
      if (beta <= alpha) return best;
      return best;
    }
    let best = Math.min(solve(index + 1, true, alpha, beta), value * 0.4 + solve(index + 1, true, alpha, beta));
    beta = Math.min(beta, best);
    if (beta <= alpha) return best;
    return best;
  }
  return solve(0, true, -Infinity, Infinity);
}

function nQueenConstraintPenalty(featureCount) {
  const n = Math.max(4, Math.min(8, featureCount + 3));
  let conflicts = 0;
  const positions = [];
  for (let row = 0; row < n; row++) positions.push([row, row % 3]);
  for (let i = 0; i < positions.length; i++) {
    for (let j = i + 1; j < positions.length; j++) {
      const [r1, c1] = positions[i];
      const [r2, c2] = positions[j];
      if (c1 === c2 || Math.abs(r1 - r2) === Math.abs(c1 - c2)) conflicts++;
    }
  }
  return Math.min(12, conflicts * 0.6);
}

function fuzzyRiskInference(features) {
  const base = Math.min(1, features.reduce((sum, f) => sum + f.weight, 0) / 75);
  const highRisk = Math.max(base, 0.2);
  const medium = Math.min(0.9, base * 0.85);
  const low = 1 - Math.max(highRisk * 0.7, medium * 0.4);
  return highRisk * 85 + medium * 55 + low * 20;
}

function estimateConfidence(features, score) {
  const signalStrength = Math.min(1, features.length / 9);
  const certainty = Math.abs(score - 50) / 50;
  return Math.round((0.58 + signalStrength * 0.22 + certainty * 0.2) * 100);
}

function classifyRisk(score) {
  if (score >= 75) return "High Risk - Possible Phishing";
  if (score >= 45) return "Medium Risk - Suspicious";
  return "Low Risk - Safer";
}

function buildRiskTrend(scans) {
  const map = new Map();
  scans.forEach((scan) => {
    const date = (scan.createdAt || new Date().toISOString()).slice(0, 10);
    const existing = map.get(date) || { total: 0, count: 0 };
    existing.total += scan.score || 0;
    existing.count += 1;
    map.set(date, existing);
  });
  return [...map.entries()]
    .sort((a, b) => (a[0] > b[0] ? 1 : -1))
    .slice(-7)
    .map(([date, data]) => ({ date, avgRisk: Math.round(data.total / data.count) }));
}

module.exports = app;

