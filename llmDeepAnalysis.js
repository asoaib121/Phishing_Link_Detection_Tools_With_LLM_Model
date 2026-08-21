/**
 * Universal LLM Deep Threat Analysis + Cross-Scan Comparison
 * Category-aware prompts for URL / Email / Web / File (Gemini / OpenAI).
 */

function getLlmConfig() {
  const provider = String(process.env.LLM_PROVIDER || "auto").toLowerCase();
  const openaiKey = process.env.OPENAI_API_KEY || "";
  const geminiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
  const openaiModel = process.env.OPENAI_MODEL || "gpt-4o-mini";
  const geminiModel = process.env.GEMINI_MODEL || "gemini-3.6-flash";
  return { provider, openaiKey, geminiKey, openaiModel, geminiModel };
}

function detectScanCategory(scan) {
  if (!scan || typeof scan !== "object") return "unknown";
  if (scan.category) return String(scan.category).toLowerCase();
  const t = String(scan.scanType || "").toLowerCase();
  if (t.includes("email") || t.includes("message")) return "email";
  if (t.includes("website") || t.includes("web") || t.includes("content")) return "web";
  if (t.includes("file") || t.includes("screenshot") || t.includes("upload")) return "file";
  if (t.includes("url") || t.includes("sandbox") || t.includes("domain")) return "url";
  if (scan.url) return "url";
  if (scan.scanned_text || scan.email) return "email";
  if (scan.html || scan.website_content) return "web";
  if (scan.file || scan.file_meta) return "file";
  return "unknown";
}

function summarizeScanForPrompt(scan) {
  if (!scan) return null;
  const cat = detectScanCategory(scan);
  return {
    id: scan.id || null,
    category: cat,
    scanType: scan.scanType,
    prediction: scan.prediction,
    risk_score: typeof scan.risk_score === "number" ? scan.risk_score : scan.score,
    confidence: scan.confidence,
    severity: scan.level,
    threat_indicators: (scan.threat_indicators || []).slice(0, 20),
    features: (scan.features || []).slice(0, 20),
    explanation: String(scan.explanation || "").slice(0, 4000),
    deep_analysis: scan.deep_analysis
      ? {
          deep_explanation: String(scan.deep_analysis.deep_explanation || "").slice(0, 2000),
          threat_category: scan.deep_analysis.threat_category || null,
        }
      : null,
    category_details: scan.category_details || scan.extra?.category_details || {},
    url: scan.url || null,
    scanned_text: String(scan.scanned_text || "").slice(0, 3000),
    website_content: String(scan.website_content || scan.html || "").slice(0, 3000),
    file_meta: scan.file_meta || null,
  };
}

function buildSingleDeepPrompt(scan) {
  const cat = detectScanCategory(scan);
  const focus = {
    url: "Focus on structural anomalies, redirect behaviors, SSL/TLS status, domain spoofing/typosquatting, IP hosting, and query-parameter lures.",
    email:
      "Focus on social engineering tactics, header/sender spoofing cues, SPF/DKIM/DMARC signals if present, malicious attachments, and credential-harvest intent.",
    web: "Focus on HTML source traps, external scripts, DOM/form vulnerabilities, iframes, fake login pages, and client-side obfuscation.",
    file: "Focus on executable/document behaviors, file hashes, entropy, embedded scripts/macros, suspicious APIs, and payload delivery techniques.",
    unknown: "Provide a thorough multi-vector phishing and malware risk assessment.",
  };

  return `You are a Senior Cyber Threat Analyst writing an Explainable AI (XAI) deep threat report for security administrators.

Scan category: ${cat.toUpperCase()}
Analyst focus: ${focus[cat] || focus.unknown}

Return ONLY valid JSON:
{
  "deep_explanation": "<long, structured, plain-English deep analysis with clear sections; 400-900 words>",
  "domain_mechanics": "<domain/URL/header/file mechanics explained>",
  "social_engineering": "<social engineering / lure tactics if any>",
  "behavioral_anomalies": "<behavioral / technical anomalies>",
  "remediation_steps": ["step1", "step2", "step3", "step4", "step5"],
  "threat_category": "<short label e.g. Credential Harvesting Phishing>",
  "matched_signatures": ["sig1", "sig2"],
  "risk_score": <0-100 integer>,
  "confidence": <0-100 integer>
}

SCAN_JSON:
${JSON.stringify(summarizeScanForPrompt(scan), null, 2)}`;
}

function buildCompareDeepPrompt(scanA, scanB) {
  const catA = detectScanCategory(scanA);
  const catB = detectScanCategory(scanB);
  const cross =
    catA !== catB
      ? `These are CROSS-CATEGORY threats (${catA} vs ${catB}). Explain how they could correlate in a full attack chain (e.g., phishing email delivering a malicious URL or attachment).`
      : `These are same-category (${catA}) scans. Compare severity, signatures, and which is more dangerous.`;

  return `You are a Senior Cyber Threat Analyst comparing two CyberShield scans for an enterprise security report.

${cross}

Return ONLY valid JSON:
{
  "deep_explanation": "<full comparison narrative, 400-900 words>",
  "correlation": "<how the two threats relate in an attack chain>",
  "delta_summary": "<who is riskier and why>",
  "remediation_steps": ["step1", "step2", "step3", "step4", "step5"],
  "comparison_table": [
    {"metric": "Risk Score", "scan_a": "<value>", "scan_b": "<value>", "delta": "<value>"},
    {"metric": "Severity", "scan_a": "<value>", "scan_b": "<value>", "delta": "<value>"},
    {"metric": "Threat Category", "scan_a": "<value>", "scan_b": "<value>", "delta": "<value>"},
    {"metric": "Matched Signatures", "scan_a": "<value>", "scan_b": "<value>", "delta": "<value>"}
  ],
  "risk_score_a": <0-100>,
  "risk_score_b": <0-100>,
  "winner_higher_risk": "A" | "B" | "tie"
}

SCAN_A_JSON:
${JSON.stringify(summarizeScanForPrompt(scanA), null, 2)}

SCAN_B_JSON:
${JSON.stringify(summarizeScanForPrompt(scanB), null, 2)}`;
}

function extractJsonObject(text) {
  const cleaned = String(text || "")
    .replace(/```json/gi, "```")
    .replace(/```/g, "")
    .trim();
  try {
    return JSON.parse(cleaned);
  } catch (_e) {
    const match = cleaned.match(/\{[\s\S]*\}/);
    if (!match) throw new Error("LLM response was not valid JSON");
    return JSON.parse(match[0]);
  }
}

async function callGeminiJson(prompt, model, apiKey) {
  const candidates = [model, "gemini-3.6-flash", "gemini-2.5-flash", "gemini-2.0-flash"];
  let lastErr = null;
  for (const m of [...new Set(candidates)]) {
    try {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
        m
      )}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.35,
            maxOutputTokens: 4096,
            responseMimeType: "application/json",
          },
        }),
      });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error(`Gemini ${response.status}: ${detail.slice(0, 220)}`);
      }
      const data = await response.json();
      const content = (data?.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join("\n");
      if (!content) throw new Error("Empty Gemini response");
      return { json: extractJsonObject(content), source: `gemini:${m}` };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Gemini deep analysis failed");
}

async function callOpenAIJson(prompt, model, apiKey) {
  const response = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.35,
      max_tokens: 3500,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: "You are a cybersecurity XAI analyst. Reply with JSON only." },
        { role: "user", content: prompt },
      ],
    }),
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`OpenAI ${response.status}: ${detail.slice(0, 220)}`);
  }
  const data = await response.json();
  const content = data?.choices?.[0]?.message?.content || "";
  return { json: extractJsonObject(content), source: `openai:${model}` };
}

async function invokeDeepLlm(prompt) {
  const cfg = getLlmConfig();
  const errors = [];
  if (cfg.geminiKey && (cfg.provider === "auto" || cfg.provider === "gemini")) {
    try {
      return await callGeminiJson(prompt, cfg.geminiModel, cfg.geminiKey);
    } catch (e) {
      errors.push(e.message);
    }
  }
  if (cfg.openaiKey && (cfg.provider === "auto" || cfg.provider === "openai")) {
    try {
      return await callOpenAIJson(prompt, cfg.openaiModel, cfg.openaiKey);
    } catch (e) {
      errors.push(e.message);
    }
  }
  return { json: null, source: "heuristic", warning: errors[0] || "No LLM API key configured" };
}

function heuristicDeepSingle(scan) {
  const cat = detectScanCategory(scan);
  const risk = typeof scan.risk_score === "number" ? scan.risk_score : scan.score || 0;
  const indicators = scan.threat_indicators || (scan.features || []).map((f) => f.name);
  const explanation = String(scan.explanation || "No prior explanation available.");
  return {
    deep_explanation: [
      `Deep Threat Analysis (${cat.toUpperCase()})`,
      "",
      `This ${cat} scan scored ${risk}/100 (${scan.prediction || "N/A"}, severity: ${scan.level || "N/A"}).`,
      "",
      "Prior XAI explanation:",
      explanation,
      "",
      "Matched signals:",
      ...(indicators.length ? indicators.map((i) => `• ${i}`) : ["• No strong signatures listed"]),
      "",
      "Note: Cloud LLM was unavailable; this is a structured heuristic deep write-up from stored scan evidence.",
    ].join("\n"),
    domain_mechanics: scan.category_details
      ? JSON.stringify(scan.category_details).slice(0, 800)
      : "Category mechanics inferred from stored scan features.",
    social_engineering: indicators.filter((i) => /urgent|phish|credential|spoof|lure|social/i.test(String(i))).join("; ") || "No explicit SE markers listed.",
    behavioral_anomalies: indicators.slice(0, 8).join("; ") || "None listed.",
    remediation_steps: [
      "Quarantine the artifact and preserve forensic copies.",
      "Block associated domains/IPs/senders at the edge.",
      "Reset credentials if users interacted with the lure.",
      "Hunt for related IOCs across mail, web proxy, and EDR.",
      "Brief users on the observed social-engineering pattern.",
    ],
    threat_category: risk >= 55 ? "Likely Phishing / Malicious" : "Low / Informational",
    matched_signatures: indicators.slice(0, 10),
    risk_score: risk,
    confidence: scan.confidence || 70,
  };
}

function heuristicDeepCompare(scanA, scanB) {
  const riskA = typeof scanA.risk_score === "number" ? scanA.risk_score : scanA.score || 0;
  const riskB = typeof scanB.risk_score === "number" ? scanB.risk_score : scanB.score || 0;
  const catA = detectScanCategory(scanA);
  const catB = detectScanCategory(scanB);
  const winner = riskA === riskB ? "tie" : riskA > riskB ? "A" : "B";
  const sigA = (scanA.threat_indicators || []).slice(0, 5).join(", ") || "-";
  const sigB = (scanB.threat_indicators || []).slice(0, 5).join(", ") || "-";
  return {
    deep_explanation: `Comparison of ${catA.toUpperCase()} scan A (risk ${riskA}) vs ${catB.toUpperCase()} scan B (risk ${riskB}). Higher risk: ${winner}. Cross-category correlation should be reviewed for shared brands, URLs, or attachment delivery patterns.`,
    correlation:
      catA !== catB
        ? `Potential attack-chain link between ${catA} and ${catB} artifacts (delivery → landing → payload).`
        : `Both artifacts are ${catA}-class; compare signatures for campaign reuse.`,
    delta_summary: `Risk delta = ${Math.abs(riskA - riskB)} points; winner=${winner}.`,
    remediation_steps: [
      "Prioritize containment on the higher-risk artifact first.",
      "Search history for related IOCs across categories.",
      "Update mail/web/file detection rules with shared signatures.",
      "Notify impacted users if interaction is confirmed.",
      "Document the comparison in the incident ticket.",
    ],
    comparison_table: [
      { metric: "Risk Score", scan_a: String(riskA), scan_b: String(riskB), delta: String(riskA - riskB) },
      { metric: "Severity", scan_a: scanA.level || "-", scan_b: scanB.level || "-", delta: "-" },
      {
        metric: "Threat Category",
        scan_a: catA,
        scan_b: catB,
        delta: catA === catB ? "same" : "cross-category",
      },
      { metric: "Matched Signatures", scan_a: sigA, scan_b: sigB, delta: "-" },
    ],
    risk_score_a: riskA,
    risk_score_b: riskB,
    winner_higher_risk: winner,
  };
}

function buildMetricDelta(scanA, scanB) {
  const riskA = typeof scanA.risk_score === "number" ? scanA.risk_score : scanA.score || 0;
  const riskB = typeof scanB.risk_score === "number" ? scanB.risk_score : scanB.score || 0;
  const sigA = scanA.threat_indicators || [];
  const sigB = scanB.threat_indicators || [];
  return [
    { metric: "Risk Score", scan_a: riskA, scan_b: riskB, delta: riskA - riskB },
    { metric: "Severity", scan_a: scanA.level || "-", scan_b: scanB.level || "-", delta: "-" },
    {
      metric: "Threat Category",
      scan_a: detectScanCategory(scanA),
      scan_b: detectScanCategory(scanB),
      delta: detectScanCategory(scanA) === detectScanCategory(scanB) ? "same" : "cross-category",
    },
    {
      metric: "Prediction",
      scan_a: scanA.prediction || "-",
      scan_b: scanB.prediction || "-",
      delta: (scanA.prediction || "") === (scanB.prediction || "") ? "same" : "differs",
    },
    {
      metric: "Matched Signatures",
      scan_a: sigA.slice(0, 6).join("; ") || "-",
      scan_b: sigB.slice(0, 6).join("; ") || "-",
      delta: `${sigA.length - sigB.length} count Δ`,
    },
    {
      metric: "Confidence",
      scan_a: scanA.confidence ?? "-",
      scan_b: scanB.confidence ?? "-",
      delta:
        typeof scanA.confidence === "number" && typeof scanB.confidence === "number"
          ? scanA.confidence - scanB.confidence
          : "-",
    },
  ];
}

async function deepAnalyzeScan(scan) {
  const prompt = buildSingleDeepPrompt(scan);
  const { json, source, warning } = await invokeDeepLlm(prompt);
  const result = json || heuristicDeepSingle(scan);
  return {
    ...result,
    deep_explanation: String(result.deep_explanation || heuristicDeepSingle(scan).deep_explanation),
    remediation_steps: Array.isArray(result.remediation_steps)
      ? result.remediation_steps.map(String)
      : heuristicDeepSingle(scan).remediation_steps,
    llm_source: source,
    warning: warning || null,
    category: detectScanCategory(scan),
    generatedAt: new Date().toISOString(),
  };
}

async function deepCompareScans(scanA, scanB) {
  const prompt = buildCompareDeepPrompt(scanA, scanB);
  const { json, source, warning } = await invokeDeepLlm(prompt);
  const heuristic = heuristicDeepCompare(scanA, scanB);
  const result = json || heuristic;
  const metric_delta = buildMetricDelta(scanA, scanB);
  return {
    ...heuristic,
    ...result,
    metric_delta,
    comparison_table: Array.isArray(result.comparison_table) && result.comparison_table.length
      ? result.comparison_table
      : heuristic.comparison_table,
    deep_explanation: String(result.deep_explanation || heuristic.deep_explanation),
    remediation_steps: Array.isArray(result.remediation_steps)
      ? result.remediation_steps.map(String)
      : heuristic.remediation_steps,
    llm_source: source,
    warning: warning || null,
    category_a: detectScanCategory(scanA),
    category_b: detectScanCategory(scanB),
    scan_a_id: scanA.id || null,
    scan_b_id: scanB.id || null,
    generatedAt: new Date().toISOString(),
  };
}

module.exports = {
  detectScanCategory,
  deepAnalyzeScan,
  deepCompareScans,
  buildMetricDelta,
  summarizeScanForPrompt,
};
