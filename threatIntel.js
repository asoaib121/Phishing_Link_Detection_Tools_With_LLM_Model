/**
 * Dynamic URL/domain extraction + live reputation / web search intel.
 * Used by the Cyber Threat Intelligence chat agent — not for canned replies.
 */

const dns = require("dns").promises;
const net = require("net");

const OFFICIAL_BRAND_DOMAINS = {
  paypal: ["paypal.com", "paypal.me"],
  microsoft: ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
  google: ["google.com", "gmail.com", "accounts.google.com", "youtube.com"],
  apple: ["apple.com", "icloud.com", "appleid.apple.com"],
  amazon: ["amazon.com", "amazon.co.uk", "aws.amazon.com"],
  facebook: ["facebook.com", "fb.com", "meta.com"],
  instagram: ["instagram.com"],
  netflix: ["netflix.com"],
  bank: [],
};

const RISKY_TLDS = new Set(["xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov", "country", "work"]);

function extractUrls(text) {
  const raw = String(text || "");
  const found = raw.match(/https?:\/\/[^\s<>"'`)\]},]+/gi) || [];
  const bare = raw.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"'`)\]},]*)?/gi) || [];
  const urls = [];
  found.forEach((u) => urls.push(u.replace(/[.,;:!?)\]}>]+$/, "")));
  bare.forEach((u) => {
    if (/^(https?:)/i.test(u)) return;
    if (/\.(png|jpe?g|gif|css|js)$/i.test(u)) return;
    urls.push(`https://${u.replace(/[.,;:!?)\]}>]+$/, "")}`);
  });
  return [...new Set(urls)].slice(0, 8);
}

function extractHostname(urlOrHost) {
  try {
    const withProto = /^https?:\/\//i.test(urlOrHost) ? urlOrHost : `https://${urlOrHost}`;
    return new URL(withProto).hostname.toLowerCase().replace(/^www\./, "");
  } catch (_e) {
    return String(urlOrHost || "")
      .toLowerCase()
      .replace(/^www\./, "")
      .split("/")[0];
  }
}

function analyzeUrlPatterns(url) {
  const hostname = extractHostname(url);
  const usesHttp = /^http:\/\//i.test(url);
  const isIp = net.isIP(hostname) !== 0 || /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const labels = hostname.split(".").filter(Boolean);
  const tld = labels[labels.length - 1] || "";
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const brandHints = [];
  Object.keys(OFFICIAL_BRAND_DOMAINS).forEach((brand) => {
    if (hostname.includes(brand) || labels.some((l) => l.includes(brand))) brandHints.push(brand);
  });

  const spoofSignals = [];
  if (usesHttp) spoofSignals.push("uses_insecure_http");
  if (isIp) spoofSignals.push("raw_ip_host");
  if (RISKY_TLDS.has(tld)) spoofSignals.push(`risky_tld_${tld}`);
  if (hyphenCount >= 2) spoofSignals.push("many_hyphens");
  if (hostname.length > 40) spoofSignals.push("very_long_hostname");
  if (/login|verify|secure|account|update|wallet|signin/i.test(url)) spoofSignals.push("credential_lure_path");

  let officialMatch = null;
  brandHints.forEach((brand) => {
    const allowed = OFFICIAL_BRAND_DOMAINS[brand] || [];
    const exact = allowed.some((d) => hostname === d || hostname.endsWith(`.${d}`));
    if (!exact && allowed.length) {
      spoofSignals.push(`brand_name_without_official_domain:${brand}`);
    } else if (exact) {
      officialMatch = brand;
    }
  });

  return {
    url,
    hostname,
    protocol: usesHttp ? "http" : "https",
    isIp,
    tld,
    brandHints,
    officialMatch,
    spoofSignals,
  };
}

async function dnsLookup(hostname) {
  if (!hostname || net.isIP(hostname)) {
    return { hostname, a: hostname && net.isIP(hostname) ? [hostname] : [], error: null };
  }
  try {
    const a = await dns.resolve4(hostname);
    return { hostname, a: a.slice(0, 5), error: null };
  } catch (err) {
    return { hostname, a: [], error: err.code || err.message };
  }
}

async function searchTavily(query, apiKey) {
  const response = await fetch("https://api.tavily.com/search", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      api_key: apiKey,
      query,
      search_depth: "basic",
      include_answer: true,
      max_results: 5,
    }),
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error(`Tavily ${response.status}: ${detail.slice(0, 180)}`);
  }
  const data = await response.json();
  return {
    provider: "tavily",
    answer: data.answer || "",
    results: (data.results || []).slice(0, 5).map((r) => ({
      title: r.title,
      url: r.url,
      content: String(r.content || "").slice(0, 280),
    })),
  };
}

async function searchDuckDuckGo(query) {
  const url = `https://api.duckduckgo.com/?q=${encodeURIComponent(query)}&format=json&no_html=1&skip_disambig=1`;
  const response = await fetch(url, {
    headers: { "User-Agent": "AI-Phishing-Detector/1.0" },
  });
  if (!response.ok) throw new Error(`DuckDuckGo ${response.status}`);
  const data = await response.json();
  const related = (data.RelatedTopics || [])
    .flatMap((t) => (t.Topics ? t.Topics : [t]))
    .filter((t) => t.Text && t.FirstURL)
    .slice(0, 5)
    .map((t) => ({ title: t.Text.slice(0, 120), url: t.FirstURL, content: t.Text.slice(0, 280) }));
  return {
    provider: "duckduckgo",
    answer: data.AbstractText || "",
    results: related,
  };
}

async function liveSearchForDomain(hostname) {
  const query = `"${hostname}" phishing OR scam OR spoof OR "credential theft" OR malware`;
  const tavilyKey = process.env.TAVILY_API_KEY || "";
  const errors = [];

  if (tavilyKey) {
    try {
      return await searchTavily(query, tavilyKey);
    } catch (err) {
      errors.push(err.message);
    }
  }

  try {
    return await searchDuckDuckGo(query);
  } catch (err) {
    errors.push(err.message);
  }

  return {
    provider: "unavailable",
    answer: "",
    results: [],
    warning: errors[0] || "No live web search provider available",
  };
}

function collectTextCorpus({ message, linkedScan, extraContext }) {
  const parts = [String(message || "")];
  const scans = [linkedScan, extraContext].filter(Boolean);
  scans.forEach((scan) => {
    parts.push(scan.explanation || "");
    parts.push((scan.threat_indicators || []).join(" "));
    parts.push((scan.reasons || []).join(" "));
    parts.push((scan.features || []).map((f) => f.name || "").join(" "));
    if (scan.extra?.whois?.owner) parts.push(String(scan.extra.whois.owner));
  });
  return parts.join("\n");
}

async function gatherThreatIntelligence({ message, linkedScan = null, extraContext = null }) {
  const corpus = collectTextCorpus({ message, linkedScan, extraContext });
  const urls = extractUrls(corpus);
  const patternAnalyses = urls.map(analyzeUrlPatterns);
  const hostnames = [...new Set(patternAnalyses.map((p) => p.hostname).filter(Boolean))].slice(0, 5);

  const dnsResults = [];
  for (const host of hostnames) {
    dnsResults.push(await dnsLookup(host));
  }

  const webIntel = [];
  for (const host of hostnames.slice(0, 3)) {
    const search = await liveSearchForDomain(host);
    webIntel.push({ hostname: host, search });
  }

  const scanSummary = linkedScan
    ? {
        id: linkedScan.id || null,
        scanType: linkedScan.scanType,
        prediction: linkedScan.prediction,
        is_phishing: linkedScan.is_phishing,
        risk_score: typeof linkedScan.risk_score === "number" ? linkedScan.risk_score : linkedScan.score,
        confidence: linkedScan.confidence,
        level: linkedScan.level,
        threat_indicators: linkedScan.threat_indicators || [],
        explanation: linkedScan.explanation || "",
        features: (linkedScan.features || []).slice(0, 12),
      }
    : null;

  return {
    extracted_urls: urls,
    pattern_analyses: patternAnalyses,
    dns: dnsResults,
    web_intelligence: webIntel,
    linked_scan: scanSummary,
    analyzed_at: new Date().toISOString(),
  };
}

module.exports = {
  extractUrls,
  extractHostname,
  analyzeUrlPatterns,
  gatherThreatIntelligence,
  OFFICIAL_BRAND_DOMAINS,
};
