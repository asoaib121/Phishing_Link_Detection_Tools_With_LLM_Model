/**
 * AI Chat Agent for /api/chat
 * Dual-mode: Cyber Threat Intelligence + General Knowledge Advisor.
 * Intent/mode detection patterns adapted from chatboot/ (ELF NLP processor).
 */

const { gatherThreatIntelligence } = require("./threatIntel");

function getLlmConfig() {
  const provider = String(process.env.LLM_PROVIDER || "auto").toLowerCase();
  const openaiKey = process.env.OPENAI_API_KEY || "";
  const geminiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
  const openaiModel = process.env.OPENAI_MODEL || "gpt-4o-mini";
  const geminiModel = process.env.GEMINI_MODEL || "gemini-3.6-flash";
  const enableGeminiSearch = String(process.env.GEMINI_GOOGLE_SEARCH || "true").toLowerCase() !== "false";
  return { provider, openaiKey, geminiKey, openaiModel, geminiModel, enableGeminiSearch };
}

const SECURITY_SYSTEM_PROMPT = `You are a Senior Cybersecurity Analyst and AI Threat Intelligence Officer.
Your core task: Analyze user inputs (emails, text, URLs, domain queries) alongside live threat intelligence JSON data. Provide authoritative, clear, structured, and actionable security advice in fluent English.

Tone & Guidelines:
- Clear, professional, authoritative, and instructive cybersecurity analysis.
- Provide detailed, step-by-step breakdowns rather than generic one-liners.
- Never ask users to click suspicious links or enter credentials.
- Base your analysis strictly on the provided context, scan metrics, and live web/domain threat intelligence.

Structure your response into the following 4 clear sections:

1. Automated Phishing Detection (Deep Contextual Analysis)
- Breakdown of input signals: HTTP vs HTTPS, domain typosquatting, social engineering lures, urgency tactics, brand impersonation.
- Cross-reference scan metrics and risk scores if present.

2. Domain & Web Threat Intelligence
- Verification against known official domain patterns.
- Signals from DNS records, WHOIS domain age, and live search reputation.

3. Threat Risk & Intent Breakdown
- Analysis of potential attacker motives (credential harvesting, 2FA bypass, financial malware, BEC).

4. Actionable Security Recommendations
- Clear steps for both scenarios: "If you have not clicked the link" vs "If you have already interacted/submitted credentials".`;

const GENERAL_SYSTEM_PROMPT = `You are CyberShield AI Advisor — an intelligent assistant embedded in a cybersecurity learning studio.
You answer ANY user question dynamically and accurately, including:
- Algorithms (sorting, searching, graph, DP, complexity analysis, pseudocode)
- Manual testing (test cases, test plans, black-box/white-box, exploratory testing, bug reporting)
- Automated testing (Selenium, Playwright, CI/CD, unit/integration/E2E, frameworks)
- Software engineering, networking, and general cybersecurity education
- Explanations, comparisons, how-to guides, and study help

Rules:
- Respond directly to the user's actual question. Do NOT force a phishing/threat report unless they asked about security threats, phishing, or a specific URL/email.
- Be clear, structured, and educational. Use short sections, bullet points, and examples when helpful.
- If the question is ambiguous, give the best answer and note assumptions briefly.
- Prefer accurate technical content over filler. Never repeat a canned template.
- Keep answers in fluent English unless the user writes in another language.`;

/**
 * Mode detection adapted from chatboot/nlp_processor.py (ELF).
 * Returns: SECURITY | WEB_SEARCH | SUMMARIZATION | NORMAL
 */
function detectMode(message, { hasLinkedScan = false } = {}) {
  const text = String(message || "").trim();
  const textLower = text.toLowerCase();
  const wordCount = text.split(/\s+/).filter(Boolean).length;

  const securityTriggers = [
    "phish",
    "spoof",
    "malware",
    "ransomware",
    "credential",
    "threat intel",
    "threat intelligence",
    "is this safe",
    "is this link",
    "suspicious url",
    "suspicious email",
    "analyze this scan",
    "risk score",
    "typosquat",
    "bec",
    "social engineering",
  ];
  if (hasLinkedScan && /(analy[sz]e|assess|review|explain|threat|risk|phish|safe|scan)/i.test(text)) {
    return "SECURITY";
  }
  if (securityTriggers.some((t) => textLower.includes(t))) return "SECURITY";
  if (/https?:\/\//i.test(text) && /(safe|phish|risk|scam|malicious|check|scan)/i.test(textLower)) {
    return "SECURITY";
  }

  if (wordCount > 80) return "SUMMARIZATION";
  const summarizeKeywords = ["summarize", "summary", "tldr", "tl;dr", "sum up", "key points of", "brief of"];
  if (summarizeKeywords.some((kw) => textLower.includes(kw))) return "SUMMARIZATION";

  const searchCommands = ["search for", "search about", "find me", "look up", "google"];
  if (searchCommands.some((cmd) => textLower.includes(cmd))) return "WEB_SEARCH";

  const questionPatterns = [
    /^(what|who|where|when|which|how|why)\s/i,
    /\?$/,
    /(tell me about|explain|define|describe)\s/i,
    /(best|top|recommend|popular)\s/i,
    /(difference|compare|vs\.?|versus)\s/i,
    /(how to|how do|how does|how can)\s/i,
    /(what is|what are|what was|what were)\s/i,
    /\b(algorithm|manual testing|automated testing|selenium|playwright|unit test|test case|complexity|big[- ]?o)\b/i,
  ];
  const simpleChat = ["how are you", "what is your name", "who are you", "what can you do", "how do you work", "what time"];
  for (const pattern of questionPatterns) {
    if (pattern.test(textLower) || pattern.test(text)) {
      if (!simpleChat.some((sc) => textLower.includes(sc))) return "WEB_SEARCH";
    }
  }

  return "NORMAL";
}

function extractSearchKeywords(message) {
  let cleaned = String(message || "").toLowerCase().trim();
  const fillers = [
    "search for",
    "search about",
    "find me",
    "look up",
    "google",
    "can you tell me",
    "tell me about",
    "i want to know",
    "please",
    "could you",
    "would you",
    "can you",
    "i need information about",
    "information about",
    "what do you know about",
    "explain to me",
    "help me understand",
    "help me find",
    "explain",
    "define",
    "describe",
    "what is the",
    "what are the",
    "what is",
    "what are",
    "what was",
    "what were",
    "how does",
    "how do",
    "how to",
    "how can",
    "why is",
    "why do",
    "difference between",
  ];
  for (const phrase of fillers) cleaned = cleaned.replace(new RegExp(`\\b${phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "gi"), " ");
  cleaned = cleaned.replace(/\s+/g, " ").replace(/^[?!.,\s]+|[?!.,\s]+$/g, "").trim();
  if (cleaned.length < 3) {
    cleaned = String(message || "")
      .toLowerCase()
      .replace(/^(search|find|google|look up)\s+/i, "")
      .replace(/[?!.,]+$/g, "")
      .trim();
  }
  return cleaned || String(message || "").trim();
}

function summarizeScan(scan) {
  if (!scan || typeof scan !== "object") return null;
  return {
    id: scan.id || null,
    scanType: scan.scanType || null,
    prediction: scan.prediction || null,
    is_phishing: scan.is_phishing,
    risk_score: typeof scan.risk_score === "number" ? scan.risk_score : scan.score,
    confidence: scan.confidence,
    level: scan.level,
    threat_indicators: scan.threat_indicators || [],
    explanation: scan.explanation || "",
    features: (scan.features || []).slice(0, 12),
    reasons: (scan.reasons || []).slice(0, 10),
    createdAt: scan.createdAt || null,
  };
}

function buildAgentContext({ message, linkedScan, recentScans, extraContext, threatIntel }) {
  return {
    user_message: String(message || "").slice(0, 8000),
    linked_scan: summarizeScan(linkedScan),
    recent_scans: (recentScans || []).slice(0, 5).map(summarizeScan).filter(Boolean),
    extra_context: summarizeScan(extraContext),
    live_threat_intelligence: threatIntel,
  };
}

function buildSecurityUserPrompt(agentContext) {
  return `Analyze the following agent context JSON containing the user query, scan metrics, and live threat intelligence. Provide a comprehensive 4-section threat assessment in English:

AGENT_CONTEXT_JSON:
${JSON.stringify(agentContext, null, 2)}`;
}

function buildGeneralUserPrompt(message, mode, knowledgeContext) {
  const parts = [
    `User mode detected: ${mode}`,
    `User question: ${String(message || "").slice(0, 8000)}`,
  ];
  if (knowledgeContext) {
    parts.push(
      "Optional live knowledge context (use to improve accuracy; do not invent sources):\n" +
        JSON.stringify(knowledgeContext, null, 2)
    );
  }
  parts.push("Answer the user's question helpfully and specifically. Do not produce a phishing report unless asked.");
  return parts.join("\n\n");
}

/**
 * Dynamic fallback synthesis from live intel only (security mode).
 */
function synthesizeDynamicReplyFromIntel(agentContext) {
  const intel = agentContext.live_threat_intelligence || {};
  const scan = agentContext.linked_scan;
  const analyses = intel.pattern_analyses || [];
  const web = intel.web_intelligence || [];
  const dns = intel.dns || [];
  const urls = intel.extracted_urls || [];

  const section1 = [
    "1. Automated Phishing Detection (Deep Contextual Analysis)",
    `Extracted ${urls.length} URL/domain signal(s) for contextual threat evaluation.`,
  ];
  if (scan) {
    section1.push(
      `Linked Scan: ${scan.scanType || "N/A"} | Prediction=${scan.prediction || "N/A"} | Risk=${scan.risk_score ?? "N/A"}% | Level=${scan.level || "N/A"}.`
    );
    if ((scan.threat_indicators || []).length) {
      section1.push(`Threat Indicators: ${(scan.threat_indicators || []).join("; ")}`);
    }
    if (scan.explanation) section1.push(`XAI Explanation: ${scan.explanation}`);
  }
  analyses.forEach((a) => {
    section1.push(
      `• ${a.hostname}: protocol=${a.protocol}, ip_host=${a.isIp}, brand_hints=${(a.brandHints || []).join(",") || "none"}, spoof_signals=${(a.spoofSignals || []).join(", ") || "none"}`
    );
  });
  if (!analyses.length) {
    section1.push(
      "No explicit URLs detected. Evaluating query based on linguistic lures, urgency markers, and social engineering context."
    );
  }

  const section2 = ["", "2. Domain & Web Threat Intelligence"];
  if (!web.length && !dns.length) {
    section2.push("Live search/DNS cache is clear. Additional signals available via API grounding.");
  }
  dns.forEach((d) => {
    section2.push(`• DNS ${d.hostname}: records=${(d.a || []).join(", ") || "none"} error=${d.error || "none"}`);
  });
  web.forEach((w) => {
    const s = w.search || {};
    section2.push(`• Web Threat Intelligence (${s.provider || "N/A"}) for ${w.hostname}:`);
    if (s.answer) section2.push(`  - Summary: ${s.answer}`);
    (s.results || []).slice(0, 3).forEach((r) => {
      section2.push(`  - ${r.title || "Result"} | ${r.url || ""} | ${String(r.content || "").slice(0, 160)}`);
    });
    if (s.warning) section2.push(`  - Warning: ${s.warning}`);
  });
  analyses.forEach((a) => {
    if (a.officialMatch) {
      section2.push(`• ${a.hostname} aligns with official domain pattern (${a.officialMatch}).`);
    } else if ((a.brandHints || []).length) {
      section2.push(
        `• ${a.hostname} contains brand keyword '${(a.brandHints || []).join(", ")}', but does not match official domain — potential spoofing.`
      );
    }
  });

  const risky =
    analyses.some((a) => (a.spoofSignals || []).length > 0) ||
    (scan && (scan.is_phishing || (scan.risk_score || 0) >= 55));
  const section3 = [
    "",
    "3. Threat Risk & Intent Breakdown",
    risky
      ? "Detected risk markers indicate potential attacker motives: harvesting login credentials, bypassing 2FA tokens, or unauthorized financial access."
      : "Low risk indicators detected. Always exercise caution before entering credentials on unverified third-party domains.",
  ];
  if (analyses.some((a) => (a.spoofSignals || []).includes("uses_insecure_http"))) {
    section3.push("Unencrypted HTTP transport detected: vulnerable to man-in-the-middle interception.");
  }
  if (analyses.some((a) => a.isIp)) {
    section3.push("Raw IP host usage detected: characteristic of illicit phishing kits.");
  }

  const section4 = [
    "",
    "4. Actionable Security Recommendations",
    "If you have NOT interacted with the link:",
    "1) Do not click on any suspicious links or attachments.",
    "2) Verify sender authenticity via official corporate channels.",
    "3) Flag or report the message to your security team.",
    "",
    "If you HAVE submitted credentials or clicked:",
    "1) Immediately reset passwords for affected accounts.",
    "2) Enable multi-factor authentication (MFA/2FA) and terminate active sessions.",
    "3) Audit recent account activity and notify security operations.",
  ];

  return [...section1, ...section2, ...section3, ...section4].join("\n");
}

/**
 * General-knowledge fallback using live search (chatboot web_search_engine style).
 */
async function searchWikipedia(query) {
  const attempts = [];
  const base = String(query || "").trim();
  if (base) attempts.push(base);
  // Progressive simplification: drop trailing qualifier words for better title matches
  const tokens = base.split(/\s+/).filter(Boolean);
  for (let n = tokens.length - 1; n >= 1; n--) {
    const candidate = tokens.slice(0, n).join(" ");
    if (candidate.length >= 3 && !attempts.includes(candidate)) attempts.push(candidate);
  }
  // Prefer known algorithm title forms
  if (/\bdijkstra\b/i.test(base)) attempts.unshift("Dijkstra's algorithm");
  if (/\bquicksort\b/i.test(base)) attempts.unshift("Quicksort");
  if (/\bbinary search\b/i.test(base)) attempts.unshift("Binary search algorithm");

  let lastErr = null;
  for (const attempt of attempts.slice(0, 5)) {
    try {
      const searchUrl = `https://en.wikipedia.org/w/api.php?action=opensearch&search=${encodeURIComponent(
        attempt
      )}&limit=3&namespace=0&format=json`;
      const searchRes = await fetch(searchUrl, {
        headers: { "User-Agent": "CyberShield-LLM-Advisor/1.0 (educational)", Accept: "application/json" },
      });
      if (!searchRes.ok) {
        lastErr = new Error(`Wikipedia search HTTP ${searchRes.status}`);
        continue;
      }
      const searchData = await searchRes.json();
      const titles = searchData[1] || [];
      const urls = searchData[3] || [];
      if (!titles.length) continue;

      const title = titles[0];
      const summaryUrl = `https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(title)}`;
      const summaryRes = await fetch(summaryUrl, {
        headers: { "User-Agent": "CyberShield-LLM-Advisor/1.0 (educational)", Accept: "application/json" },
      });
      if (!summaryRes.ok) {
        lastErr = new Error(`Wikipedia summary HTTP ${summaryRes.status}`);
        continue;
      }
      const summary = await summaryRes.json();
      return {
        query,
        provider: "wikipedia",
        answer: summary.extract || "",
        results: titles.slice(0, 3).map((t, i) => ({
          title: t,
          url: urls[i] || "",
          content: i === 0 ? String(summary.extract || "").slice(0, 320) : t,
        })),
        heading: summary.title || title,
      };
    } catch (err) {
      lastErr = err;
    }
  }
  if (lastErr) throw lastErr;
  return null;
}

async function gatherGeneralKnowledge(query) {
  const q = extractSearchKeywords(query);
  const tavilyKey = process.env.TAVILY_API_KEY || "";
  const errors = [];

  if (tavilyKey) {
    try {
      const response = await fetch("https://api.tavily.com/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          api_key: tavilyKey,
          query: q,
          search_depth: "basic",
          include_answer: true,
          max_results: 5,
        }),
      });
      if (response.ok) {
        const data = await response.json();
        const packed = {
          query: q,
          provider: "tavily",
          answer: data.answer || "",
          results: (data.results || []).slice(0, 5).map((r) => ({
            title: r.title,
            url: r.url,
            content: String(r.content || "").slice(0, 320),
          })),
        };
        if (packed.answer || packed.results.length) return packed;
      } else {
        errors.push(`Tavily HTTP ${response.status}`);
      }
    } catch (err) {
      errors.push(err.message);
    }
  }

  try {
    const url = `https://api.duckduckgo.com/?q=${encodeURIComponent(q)}&format=json&no_html=1&skip_disambig=1`;
    const response = await fetch(url, {
      headers: { "User-Agent": "CyberShield-LLM-Advisor/1.0" },
    });
    if (response.ok) {
      const data = await response.json();
      const related = (data.RelatedTopics || [])
        .flatMap((t) => (t.Topics ? t.Topics : [t]))
        .filter((t) => t.Text && t.FirstURL)
        .slice(0, 5)
        .map((t) => ({
          title: t.Text.slice(0, 120),
          url: t.FirstURL,
          content: t.Text.slice(0, 280),
        }));
      if (data.AbstractText || related.length) {
        return {
          query: q,
          provider: "duckduckgo",
          answer: data.AbstractText || "",
          results: related,
          heading: data.Heading || "",
        };
      }
    } else {
      errors.push(`DuckDuckGo HTTP ${response.status}`);
    }
  } catch (err) {
    errors.push(err.message);
  }

  try {
    const wiki = await searchWikipedia(q);
    if (wiki && (wiki.answer || wiki.results.length)) return wiki;
  } catch (err) {
    errors.push(err.message);
  }

  // Split comparison queries and merge Wikipedia summaries (e.g. manual vs automated testing)
  const vsSplit = q.split(/\s+(?:vs\.?|versus|compared to|difference between)\s+/i).filter(Boolean);
  if (vsSplit.length >= 2) {
    try {
      const parts = [];
      for (const part of vsSplit.slice(0, 2)) {
        const wiki = await searchWikipedia(part.trim());
        if (wiki?.answer) {
          parts.push({ title: wiki.heading || part, url: wiki.results?.[0]?.url || "", content: wiki.answer.slice(0, 400) });
        }
      }
      if (parts.length) {
        return {
          query: q,
          provider: "wikipedia-compare",
          answer: parts.map((p) => `${p.title}: ${p.content}`).join("\n\n"),
          results: parts,
        };
      }
    } catch (err) {
      errors.push(err.message);
    }
  }

  return { query: q, provider: "unavailable", answer: "", results: [], warning: errors[0] || "No search provider" };
}

function synthesizeGeneralReply(message, knowledge) {
  const q = knowledge?.query || extractSearchKeywords(message);
  const lines = [`Answer for: ${q}`, ""];

  if (knowledge?.answer) {
    lines.push(knowledge.answer, "");
  }

  if ((knowledge?.results || []).length) {
    lines.push("Key points from live sources:");
    knowledge.results.slice(0, 5).forEach((r, i) => {
      lines.push(`${i + 1}. ${r.title || "Result"}`);
      if (r.content) lines.push(`   ${r.content}`);
      if (r.url) lines.push(`   ${r.url}`);
    });
    lines.push("");
  }

  if (!knowledge?.answer && !(knowledge?.results || []).length) {
    lines.push(
      "I could not reach a live knowledge provider right now.",
      "Set GEMINI_API_KEY (recommended) or OPENAI_API_KEY in your .env file for full dynamic answers on topics like algorithms, manual testing, and automated testing.",
      "You can also save a Gemini key from the Gemini Studio tab in the UI."
    );
  } else {
    lines.push(`Sources provider: ${knowledge.provider || "web"}`);
  }

  return lines.join("\n");
}

async function callOpenAIAgent({ systemPrompt, userPrompt, priorMessages, model, apiKey }) {
  const messages = [
    { role: "system", content: systemPrompt },
    ...(Array.isArray(priorMessages) ? priorMessages.slice(-6) : []),
    { role: "user", content: userPrompt },
  ];
  const response = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.4,
      max_tokens: 2500,
      messages,
    }),
  });
  if (!response.ok) {
    const errText = await response.text();
    throw new Error(`OpenAI API HTTP ${response.status}: ${errText.slice(0, 300)}`);
  }
  const data = await response.json();
  const text = data.choices?.[0]?.message?.content || "";
  if (!text) throw new Error("OpenAI returned empty text");
  return text;
}

async function callGeminiAgent({ systemPrompt, userPrompt, priorMessages, model, apiKey, enableSearch }) {
  const contents = [];
  if (Array.isArray(priorMessages)) {
    priorMessages.slice(-6).forEach((m) => {
      contents.push({
        role: m.role === "assistant" ? "model" : "user",
        parts: [{ text: String(m.content || "") }],
      });
    });
  }
  contents.push({
    role: "user",
    parts: [{ text: `${systemPrompt}\n\n${userPrompt}` }],
  });

  async function requestOnce(withSearch) {
    const body = {
      contents,
      generationConfig: {
        temperature: 0.35,
        maxOutputTokens: 2500,
      },
    };
    if (withSearch) {
      body.tools = [{ google_search: {} }];
    }

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${apiKey}`;
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const errText = await response.text();
      const err = new Error(`Gemini API HTTP ${response.status}: ${errText.slice(0, 300)}`);
      err.status = response.status;
      throw err;
    }
    const data = await response.json();
    const candidate = data.candidates?.[0];
    const parts = candidate?.content?.parts || [];
    const text = parts
      .map((p) => p.text || "")
      .join("\n")
      .trim();
    if (!text) throw new Error("Gemini returned empty text");
    return text;
  }

  try {
    return await requestOnce(Boolean(enableSearch));
  } catch (err) {
    // Quota/rate limits often hit harder with Google Search grounding — retry plain generation.
    if (enableSearch && (err.status === 429 || /HTTP 429|RESOURCE_EXHAUSTED|quota/i.test(String(err.message || "")))) {
      console.warn("Gemini search grounding failed; retrying without search:", err.message);
      return await requestOnce(false);
    }
    throw err;
  }
}

async function invokeLlm({ systemPrompt, userPrompt, priorMessages, enableSearch }) {
  const cfg = getLlmConfig();
  let replyText = "";
  let providerUsed = "";
  const errors = [];

  // Prefer Gemini in auto mode when both keys exist (search grounding).
  const tryGeminiFirst =
    cfg.provider === "gemini" || (cfg.provider === "auto" && cfg.geminiKey);
  const tryOpenAI =
    cfg.provider === "openai" || (cfg.provider === "auto" && cfg.openaiKey);

  if (tryGeminiFirst && cfg.geminiKey) {
    try {
      replyText = await callGeminiAgent({
        systemPrompt,
        userPrompt,
        priorMessages,
        model: cfg.geminiModel,
        apiKey: cfg.geminiKey,
        enableSearch: enableSearch && cfg.enableGeminiSearch,
      });
      providerUsed = `gemini:${cfg.geminiModel}`;
    } catch (e) {
      console.warn("Gemini agent failed:", e.message);
      errors.push(e.message);
    }
  }

  if (!replyText && tryOpenAI && cfg.openaiKey) {
    try {
      replyText = await callOpenAIAgent({
        systemPrompt,
        userPrompt,
        priorMessages,
        model: cfg.openaiModel,
        apiKey: cfg.openaiKey,
      });
      providerUsed = `openai:${cfg.openaiModel}`;
    } catch (e) {
      console.warn("OpenAI agent failed:", e.message);
      errors.push(e.message);
    }
  }

  // If auto preferred OpenAI first historically — also try Gemini second when OpenAI-only preference failed
  if (!replyText && !tryGeminiFirst && cfg.geminiKey && (cfg.provider === "auto" || cfg.provider === "gemini")) {
    try {
      replyText = await callGeminiAgent({
        systemPrompt,
        userPrompt,
        priorMessages,
        model: cfg.geminiModel,
        apiKey: cfg.geminiKey,
        enableSearch: enableSearch && cfg.enableGeminiSearch,
      });
      providerUsed = `gemini:${cfg.geminiModel}`;
    } catch (e) {
      console.warn("Gemini agent failed:", e.message);
      errors.push(e.message);
    }
  }

  return { replyText, providerUsed, errors, cfg };
}

async function chatWithSecurityAssistant(payload = {}) {
  const { message, linkedScan, recentScans, extraContext, priorMessages } = payload;
  const mode = detectMode(message, { hasLinkedScan: Boolean(linkedScan) });
  const isSecurity = mode === "SECURITY";

  if (isSecurity) {
    const threatIntel = await gatherThreatIntelligence({
      message,
      linkedScan,
      recentScans,
      extraContext,
    });
    const agentContext = buildAgentContext({
      message,
      linkedScan,
      recentScans,
      extraContext,
      threatIntel,
    });
    const userPrompt = buildSecurityUserPrompt(agentContext);
    const { replyText, providerUsed, errors } = await invokeLlm({
      systemPrompt: SECURITY_SYSTEM_PROMPT,
      userPrompt,
      priorMessages,
      enableSearch: true,
    });

    const reply = replyText || synthesizeDynamicReplyFromIntel(agentContext);
    return {
      reply,
      provider: replyText ? providerUsed : "heuristic-dynamic-intel",
      source: replyText ? providerUsed : "heuristic-dynamic-intel",
      mode,
      agentContext,
      threat_intel: threatIntel,
      warning: !replyText && errors.length ? errors[0] : null,
      timestamp: new Date().toISOString(),
    };
  }

  // General / educational / search / summarization modes (from chatboot routing)
  const knowledge = await gatherGeneralKnowledge(message);
  const userPrompt = buildGeneralUserPrompt(message, mode, knowledge);
  const { replyText, providerUsed, errors, cfg } = await invokeLlm({
    systemPrompt: GENERAL_SYSTEM_PROMPT,
    userPrompt,
    priorMessages,
    enableSearch: mode === "WEB_SEARCH" || mode === "SUMMARIZATION",
  });

  const reply = replyText || synthesizeGeneralReply(message, knowledge);
  const source = replyText
    ? providerUsed
    : knowledge?.provider && knowledge.provider !== "unavailable"
      ? `web-fallback:${knowledge.provider}`
      : "general-fallback";

  let warning = null;
  if (!replyText) {
    if (!cfg.geminiKey && !cfg.openaiKey) {
      warning = "No GEMINI_API_KEY or OPENAI_API_KEY configured. Using live web fallback when available.";
    } else if (errors.length) {
      warning = errors[0];
    }
  }

  return {
    reply,
    provider: source,
    source,
    mode,
    knowledge,
    warning,
    timestamp: new Date().toISOString(),
  };
}

async function testGeminiConnection(overrideKey = null, overrideModel = null) {
  const cfg = getLlmConfig();
  const apiKey = overrideKey || cfg.geminiKey;
  const model = overrideModel || cfg.geminiModel;
  if (!apiKey) {
    return { ok: false, message: "GEMINI_API_KEY is not configured in .env" };
  }
  const start = Date.now();
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${apiKey}`;
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: "Respond with 'OK' if server connection is healthy." }] }],
      }),
    });
    const latency = Date.now() - start;
    if (!res.ok) {
      const err = await res.text();
      return { ok: false, status: res.status, message: err.slice(0, 200), latency };
    }
    const data = await res.json();
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text || "OK";
    return { ok: true, text: text.trim(), latency, model };
  } catch (err) {
    return { ok: false, message: err.message, latency: Date.now() - start };
  }
}

module.exports = {
  chatWithSecurityAssistant,
  summarizeScan,
  testGeminiConnection,
  detectMode,
  extractSearchKeywords,
  getLlmConfig,
};
