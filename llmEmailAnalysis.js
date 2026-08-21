/**
 * LLM-powered email/text phishing analysis (OpenAI GPT-4o-mini or Gemini).
 * Falls back to a contextual heuristic analyzer when no API key is configured.
 */

function getLlmConfig() {
  const provider = String(process.env.LLM_PROVIDER || "auto").toLowerCase();
  const openaiKey = process.env.OPENAI_API_KEY || "";
  const geminiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || "";
  const openaiModel = process.env.OPENAI_MODEL || "gpt-4o-mini";
  const geminiModel = process.env.GEMINI_MODEL || "gemini-3.6-flash";
  return { provider, openaiKey, geminiKey, openaiModel, geminiModel };
}

function buildAnalysisPrompt(text, ruleHints) {
  const hints = Array.isArray(ruleHints) && ruleHints.length
    ? ruleHints.join("; ")
    : "none";
  return `You are a cybersecurity analyst specializing in phishing and social engineering detection.
Analyze the email/message below for: Social Engineering, Urgency, Intent (credential theft, malware, BEC), and Spoofing.

Return ONLY valid JSON with this exact shape (no markdown):
{
  "risk_score": <integer 0-100>,
  "is_phishing": <boolean>,
  "threat_indicators": [<short strings>],
  "explanation": "<clear human-readable XAI explanation of why this is flagged or considered safe>"
}

Guidance:
- risk_score 0-30: likely safe; 31-54: suspicious; 55-100: likely phishing.
- threat_indicators examples: "spoofed urgency", "suspicious link", "fake domain reference", "credential harvest intent", "brand impersonation".
- If safe, still explain why; threat_indicators may be empty.
- Consider rule-engine hints as weak prior signals, not ground truth.

Rule-engine hints: ${hints}

EMAIL/MESSAGE:
"""
${String(text).slice(0, 8000)}
"""`;
}

function normalizeLlmResult(raw, source) {
  const risk = clampInt(raw.risk_score ?? raw.riskScore ?? 0, 0, 100);
  const indicators = Array.isArray(raw.threat_indicators)
    ? raw.threat_indicators.map((item) => String(item).trim()).filter(Boolean)
    : Array.isArray(raw.threatIndicators)
      ? raw.threatIndicators.map((item) => String(item).trim()).filter(Boolean)
      : [];
  const explanation = String(
    raw.explanation || raw.xai || "No LLM explanation available."
  ).trim();
  const isPhishing =
    typeof raw.is_phishing === "boolean"
      ? raw.is_phishing
      : typeof raw.isPhishing === "boolean"
        ? raw.isPhishing
        : risk >= 55;

  return {
    risk_score: risk,
    is_phishing: isPhishing,
    threat_indicators: indicators.slice(0, 12),
    explanation,
    llm_source: source,
  };
}

function clampInt(value, min, max) {
  const n = Math.round(Number(value) || 0);
  return Math.max(min, Math.min(max, n));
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

async function callOpenAI(text, ruleHints, model, apiKey) {
  const response = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      response_format: { type: "json_object" },
      messages: [
        {
          role: "system",
          content:
            "You detect phishing and social engineering. Always reply with compact JSON only.",
        },
        { role: "user", content: buildAnalysisPrompt(text, ruleHints) },
      ],
    }),
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`OpenAI error ${response.status}: ${detail.slice(0, 240)}`);
  }
  const data = await response.json();
  const content = data?.choices?.[0]?.message?.content || "";
  return normalizeLlmResult(extractJsonObject(content), `openai:${model}`);
}

async function callGemini(text, ruleHints, model, apiKey) {
  const candidates = [model, "gemini-3.6-flash", "gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash"];
  const uniqueModels = [...new Set(candidates)];
  let lastErr = null;

  for (const m of uniqueModels) {
    try {
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
        m
      )}:generateContent?key=${encodeURIComponent(apiKey)}`;
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: buildAnalysisPrompt(text, ruleHints) }] }],
          generationConfig: {
            temperature: 0.2,
            responseMimeType: "application/json",
          },
        }),
      });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error(`Gemini error ${response.status}: ${detail.slice(0, 240)}`);
      }
      const data = await response.json();
      const content = data?.candidates?.[0]?.content?.parts?.[0]?.text || "";
      if (content) {
        return normalizeLlmResult(extractJsonObject(content), `gemini:${m}`);
      }
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Gemini API call failed for all model candidates");
}

/**
 * Contextual fallback when no cloud LLM key is available.
 * Still produces the same JSON contract for Social Engineering / Urgency / Intent / Spoofing.
 */
function contextualHeuristicAnalysis(text, ruleHints) {
  const raw = String(text || "");
  const lower = raw.toLowerCase();
  const indicators = [];
  let score = 8;

  // 1. Zero-width character obfuscation / Unicode spoofing check
  if (/[\u200B-\u200D\uFEFF\u202A-\u202E]/.test(raw)) {
    score += 22;
    indicators.push("zero-width / unicode obfuscation detected");
  }

  // 2. Typosquatting / Homograph cues
  if (/\b(g00gle|paypaI|rncrosoft|micros0ft|appIe|amaz0n|0ffice365|secur1ty|bank1ng)\b/i.test(raw)) {
    score += 24;
    indicators.push("homograph / typosquatting brand spoofing");
  }

  // 3. Urgency & Pressure language
  const urgencyHits = (raw.match(/\b(urgent|immediately|final warning|act now|within \d+\s*hours?|account will be|suspended|locked|termination notice)\b/gi) || []).length;
  if (urgencyHits) {
    score += Math.min(28, 12 + urgencyHits * 6);
    indicators.push("spoofed urgency & pressure language");
  }

  // 4. Social Engineering lure keywords
  const seHits = (raw.match(/\b(verify|confirm|click here|reset password|update payment|unusual activity|secure your account|action required|claim reward)\b/gi) || []).length;
  if (seHits) {
    score += Math.min(24, 8 + seHits * 5);
    indicators.push("social engineering action bait");
  }

  // 5. Brand impersonation + Security lure
  const brands = ["paypal", "microsoft", "google", "apple", "amazon", "bank", "irs", "netflix", "dhl", "fedex", "binance", "meta", "facebook"];
  const brandHit = brands.find((b) => lower.includes(b));
  if (brandHit && /(suspended|verify|security|locked|unusual|confirm|restricted)/i.test(raw)) {
    score += 18;
    indicators.push(`brand impersonation (${brandHit})`);
  }

  // 6. Outbound links & High-risk TLD analysis (PhishTank/OpenPhish features)
  const links = raw.match(/https?:\/\/[^\s)]+/gi) || [];
  if (links.length) {
    score += Math.min(16, links.length * 5);
    indicators.push(links.length > 2 ? "high outbound link density" : "suspicious outbound link");
    const spoofedDomain = links.some((link) =>
      /\.(xyz|top|tk|ml|ga|cf|click|info|work|zip|mov|monster|beauty|rest)\b/i.test(link) ||
      /(\d{1,3}\.){3}\d{1,3}/.test(link) ||
      /bit\.ly|tinyurl|t\.co|is\.gd|cutt\.ly/i.test(link)
    );
    if (spoofedDomain) {
      score += 18;
      indicators.push("high-risk TLD or obfuscated link domain");
    }
  }

  // 7. BEC / Credential & Wire Transfer harvest intent
  if (/\b(password|ssn|social security|credit card|otp|one-time code|wire transfer|gift card|direct deposit|payroll)\b/i.test(raw)) {
    score += 20;
    indicators.push("BEC / credential or payment harvest intent");
  }

  // 8. Generic greeting cue
  if (/\b(dear customer|valued member|account holder|dear user|undisclosed recipients)\b/i.test(raw)) {
    score += 8;
    indicators.push("generic greeting (spoofing cue)");
  }

  (ruleHints || []).forEach((hint) => {
    if (hint && !indicators.some((i) => i.toLowerCase().includes(String(hint).toLowerCase().slice(0, 18)))) {
      score += 4;
    }
  });

  score = clampInt(score, 0, 100);
  const isPhishing = score >= 55;
  const uniqueIndicators = [...new Set(indicators)];

  let explanation;
  if (isPhishing) {
    explanation =
      `Contextual analysis flagged this message as likely phishing (risk ${score}%). ` +
      `Detected patterns: ${uniqueIndicators.join(", ") || "combined social-engineering cues"}. ` +
      "The tone and requests align with common credential-theft or account-takeover campaigns.";
  } else if (score >= 35) {
    explanation =
      `Contextual analysis marks this message as suspicious (risk ${score}%). ` +
      (uniqueIndicators.length
        ? `Weak indicators: ${uniqueIndicators.join(", ")}. `
        : "") +
      "Verify the sender through a trusted channel before taking any action.";
  } else {
    explanation =
      `Contextual analysis considers this message comparatively safe (risk ${score}%). ` +
      "No strong social-engineering, urgency, spoofing, or credential-harvest patterns were found. " +
      "Still avoid clicking unexpected links if the source is unfamiliar.";
  }

  return normalizeLlmResult(
    {
      risk_score: score,
      is_phishing: isPhishing,
      threat_indicators: uniqueIndicators,
      explanation,
    },
    "local-contextual"
  );
}

async function analyzeEmailWithLlm(text, ruleHints = []) {
  const cfg = getLlmConfig();
  const errors = [];

  const tryOpenAI = async () => {
    if (!cfg.openaiKey) throw new Error("OPENAI_API_KEY not set");
    return callOpenAI(text, ruleHints, cfg.openaiModel, cfg.openaiKey);
  };
  const tryGemini = async () => {
    if (!cfg.geminiKey) throw new Error("GEMINI_API_KEY not set");
    return callGemini(text, ruleHints, cfg.geminiModel, cfg.geminiKey);
  };

  try {
    if (cfg.provider === "openai") return await tryOpenAI();
    if (cfg.provider === "gemini") return await tryGemini();

    // auto: prefer OpenAI, then Gemini
    if (cfg.openaiKey) {
      try {
        return await tryOpenAI();
      } catch (err) {
        errors.push(err.message);
      }
    }
    if (cfg.geminiKey) {
      try {
        return await tryGemini();
      } catch (err) {
        errors.push(err.message);
      }
    }
  } catch (err) {
    errors.push(err.message);
  }

  const fallback = contextualHeuristicAnalysis(text, ruleHints);
  if (errors.length) {
    fallback.llm_warning = errors[0];
  }
  return fallback;
}

module.exports = {
  analyzeEmailWithLlm,
  contextualHeuristicAnalysis,
};
