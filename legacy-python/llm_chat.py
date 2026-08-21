from __future__ import annotations

from typing import Any, Dict, List, Optional
import json
import os
import time

import requests

SYSTEM_PROMPT = """You are a Senior Cybersecurity Analyst and AI Threat Intelligence Officer.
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
- Clear steps for both scenarios: "If you have not clicked the link" vs "If you have already interacted/submitted credentials"."""


def get_llm_config() -> Dict[str, Any]:
    provider = os.getenv("LLM_PROVIDER", "auto").lower()
    openai_key = os.getenv("OPENAI_API_KEY", "")
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY", "")
    openai_model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    gemini_model = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
    enable_gemini_search = os.getenv("GEMINI_GOOGLE_SEARCH", "true").lower() != "false"
    return {
        "provider": provider,
        "openai_key": openai_key,
        "gemini_key": gemini_key,
        "openai_model": openai_model,
        "gemini_model": gemini_model,
        "enable_gemini_search": enable_gemini_search,
    }


def summarize_scan(scan: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not scan or not isinstance(scan, dict):
        return None
    return {
        "id": scan.get("id"),
        "scanType": scan.get("scanType"),
        "prediction": scan.get("prediction"),
        "is_phishing": scan.get("is_phishing"),
        "risk_score": scan.get("risk_score") if scan.get("risk_score") is not None else scan.get("score"),
        "confidence": scan.get("confidence"),
        "level": scan.get("level"),
        "threat_indicators": scan.get("threat_indicators", []),
        "explanation": scan.get("explanation", ""),
        "features": scan.get("features", [])[:12],
        "reasons": scan.get("reasons", [])[:10],
        "createdAt": scan.get("createdAt"),
    }


def build_agent_context(
    message: str,
    linked_scan: Optional[Dict[str, Any]],
    recent_scans: Optional[List[Dict[str, Any]]],
    extra_context: Optional[Dict[str, Any]],
    threat_intel: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "user_message": str(message or "")[:8000],
        "linked_scan": summarize_scan(linked_scan),
        "recent_scans": [summarize_scan(s) for s in (recent_scans or [])[:5] if s],
        "extra_context": summarize_scan(extra_context),
        "live_threat_intelligence": threat_intel,
    }


def build_user_prompt(agent_context: Dict[str, Any]) -> str:
    return (
        "Analyze the following agent context JSON containing the user query, scan metrics, and live threat intelligence. "
        "Provide a comprehensive 4-section threat assessment in English:\n\n"
        f"AGENT_CONTEXT_JSON:\n{json.dumps(agent_context, indent=2)}"
    )


def synthesize_dynamic_reply_from_intel(agent_context: Dict[str, Any]) -> str:
    intel = agent_context.get("live_threat_intelligence") or {}
    scan = agent_context.get("linked_scan") or {}
    analyses = intel.get("pattern_analyses", [])
    web = intel.get("web_intelligence", [])
    dns = intel.get("dns", [])
    urls = intel.get("extracted_urls", [])

    section1 = [
        "1. Automated Phishing Detection (Deep Contextual Analysis)",
        f"Extracted {len(urls)} URL/domain signal(s) for contextual threat evaluation.",
    ]
    if scan:
        section1.append(
            f"Linked Scan: {scan.get('scanType', 'N/A')} | Prediction={scan.get('prediction', 'N/A')} | "
            f"Risk={scan.get('risk_score', 'N/A')}% | Level={scan.get('level', 'N/A')}."
        )
        if scan.get("threat_indicators"):
            section1.append("Threat Indicators: " + "; ".join(scan.get("threat_indicators", [])))
        if scan.get("explanation"):
            section1.append(f"XAI Explanation: {scan.get('explanation')}")

    for a in analyses:
        section1.append(
            f"• {a.get('hostname')}: protocol={a.get('protocol')}, ip_host={a.get('isIp')}, "
            f"brand_hints={','.join(a.get('brandHints', []) or []) or 'none'}, "
            f"spoof_signals={', '.join(a.get('spoofSignals', []) or []) or 'none'}"
        )
    if not analyses:
        section1.append("No explicit URLs detected. Evaluating query based on linguistic lures, urgency markers, and social engineering context.")

    section2 = ["", "2. Domain & Web Threat Intelligence"]
    if not web and not dns:
        section2.append("Live search/DNS cache is clear. Additional signals available via API grounding.")

    for d in dns:
        section2.append(f"• DNS {d.get('hostname')}: records={', '.join(d.get('a', []) or []) or 'none'} error={d.get('error', 'none')}")

    for w in web:
        s = w.get("search", {})
        section2.append(f"• Web Threat Intelligence ({s.get('provider', 'N/A')}) for {w.get('hostname')}:")
        if s.get("answer"):
            section2.append(f"  - Summary: {s.get('answer')}")
        for r in (s.get("results") or [])[:3]:
            section2.append(f"  - {r.get('title', 'Result')} | {r.get('url', '')} | {str(r.get('content', ''))[:160]}")

    for a in analyses:
        if a.get("officialMatch"):
            section2.append(f"• {a.get('hostname')} aligns with official domain pattern ({a.get('officialMatch')}).")
        elif a.get("brandHints"):
            section2.append(
                f"• {a.get('hostname')} contains brand keyword '{', '.join(a.get('brandHints') or [])}', "
                "but does not match official domain — potential spoofing."
            )

    risky = any(len(a.get("spoofSignals") or []) > 0 for a in analyses) or bool(scan.get("is_phishing") or (scan.get("risk_score") or 0) >= 55)
    section3 = [
        "",
        "3. Threat Risk & Intent Breakdown",
        (
            "Detected risk markers indicate potential attacker motives: harvesting login credentials, "
            "bypassing 2FA tokens, or unauthorized financial access."
            if risky
            else "Low risk indicators detected. Always exercise caution before entering credentials on unverified third-party domains."
        ),
    ]

    section4 = [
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
    ]

    return "\n".join(section1 + section2 + section3 + section4)


def chat_with_security_assistant(payload: Dict[str, Any]) -> Dict[str, Any]:
    from threat_intel import gather_threat_intelligence

    message = payload.get("message", "")
    linked_scan = payload.get("linkedScan")
    recent_scans = payload.get("recentScans")
    extra_context = payload.get("extraContext")
    prior_messages = payload.get("priorMessages", [])

    cfg = get_llm_config()
    threat_intel = gather_threat_intelligence(message, linked_scan, recent_scans, extra_context)
    agent_context = build_agent_context(message, linked_scan, recent_scans, extra_context, threat_intel)
    user_prompt = build_user_prompt(agent_context)

    reply_text = ""
    provider_used = "heuristic-intel"

    if cfg["gemini_key"]:
        try:
            endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{cfg['gemini_model']}:generateContent?key={cfg['gemini_key']}"
            contents = []
            for m in (prior_messages or [])[-6:]:
                role = "model" if m.get("role") == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": str(m.get("content", ""))}]})
            contents.append({"role": "user", "parts": [{"text": f"{SYSTEM_PROMPT}\n\n{user_prompt}"}]})

            body = {
                "contents": contents,
                "generationConfig": {"temperature": 0.35, "maxOutputTokens": 2500},
            }
            if cfg["enable_gemini_search"]:
                body["tools"] = [{"google_search": {}}]

            res = requests.post(endpoint, json=body, timeout=25)
            if res.ok:
                data = res.json()
                parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
                if text:
                    reply_text = text
                    provider_used = f"gemini:{cfg['gemini_model']}"
        except Exception as e:
            print("Gemini call failed:", e)

    if not reply_text:
        reply_text = synthesize_dynamic_reply_from_intel(agent_context)
        provider_used = "heuristic-dynamic-intel"

    return {
        "reply": reply_text,
        "provider": provider_used,
        "agentContext": agent_context,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def test_gemini_connection() -> Dict[str, Any]:
    cfg = get_llm_config()
    if not cfg["gemini_key"]:
        return {"ok": False, "message": "GEMINI_API_KEY is not configured in .env"}
    start = time.time()
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{cfg['gemini_model']}:generateContent?key={cfg['gemini_key']}"
    try:
        res = requests.post(
            endpoint,
            json={"contents": [{"role": "user", "parts": [{"text": "Respond with 'OK' if server connection is healthy."}]}]},
            timeout=10,
        )
        latency = int((time.time() - start) * 1000)
        if not res.ok:
            return {"ok": False, "status": res.status_code, "message": res.text[:200], "latency": latency}
        data = res.json()
        text = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "OK")
        return {"ok": True, "text": text.strip(), "latency": latency, "model": cfg["gemini_model"]}
    except Exception as e:
        return {"ok": False, "message": str(e), "latency": int((time.time() - start) * 1000)}
