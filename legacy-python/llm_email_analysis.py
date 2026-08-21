"""LLM-powered email/text phishing analysis (OpenAI or Gemini) with local fallback."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


def _clamp_int(value: Any, minimum: int = 0, maximum: int = 100) -> int:
    try:
        number = int(round(float(value)))
    except (TypeError, ValueError):
        number = 0
    return max(minimum, min(maximum, number))


def _build_prompt(text: str, rule_hints: List[str]) -> str:
    hints = "; ".join(rule_hints) if rule_hints else "none"
    body = str(text)[:8000]
    return f"""You are a cybersecurity analyst specializing in phishing and social engineering detection.
Analyze the email/message below for: Social Engineering, Urgency, Intent (credential theft, malware, BEC), and Spoofing.

Return ONLY valid JSON with this exact shape (no markdown):
{{
  "risk_score": <integer 0-100>,
  "is_phishing": <boolean>,
  "threat_indicators": [<short strings>],
  "explanation": "<clear human-readable XAI explanation of why this is flagged or considered safe>"
}}

Guidance:
- risk_score 0-30: likely safe; 31-54: suspicious; 55-100: likely phishing.
- threat_indicators examples: "spoofed urgency", "suspicious link", "fake domain reference", "credential harvest intent", "brand impersonation".
- If safe, still explain why; threat_indicators may be empty.
- Consider rule-engine hints as weak prior signals, not ground truth.

Rule-engine hints: {hints}

EMAIL/MESSAGE:
\"\"\"
{body}
\"\"\"
"""


def _normalize(raw: Dict[str, Any], source: str) -> Dict[str, Any]:
    risk = _clamp_int(raw.get("risk_score", raw.get("riskScore", 0)))
    indicators = raw.get("threat_indicators") or raw.get("threatIndicators") or []
    if not isinstance(indicators, list):
        indicators = []
    indicators = [str(item).strip() for item in indicators if str(item).strip()][:12]
    explanation = str(raw.get("explanation") or raw.get("xai") or "No LLM explanation available.").strip()
    if "is_phishing" in raw and isinstance(raw["is_phishing"], bool):
        is_phishing = raw["is_phishing"]
    elif "isPhishing" in raw and isinstance(raw["isPhishing"], bool):
        is_phishing = raw["isPhishing"]
    else:
        is_phishing = risk >= 55
    return {
        "risk_score": risk,
        "is_phishing": is_phishing,
        "threat_indicators": indicators,
        "explanation": explanation,
        "llm_source": source,
    }


def _extract_json(text: str) -> Dict[str, Any]:
    cleaned = re.sub(r"```json|```", "", str(text or ""), flags=re.I).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if not match:
            raise ValueError("LLM response was not valid JSON")
        return json.loads(match.group(0))


def _http_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers or {"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=35) as response:
        return json.loads(response.read().decode("utf-8"))


def _call_openai(text: str, rule_hints: List[str], model: str, api_key: str) -> Dict[str, Any]:
    data = _http_json(
        "https://api.openai.com/v1/chat/completions",
        {
            "model": model,
            "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "You detect phishing and social engineering. Always reply with compact JSON only.",
                },
                {"role": "user", "content": _build_prompt(text, rule_hints)},
            ],
        },
        {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    content = (((data.get("choices") or [{}])[0].get("message") or {}).get("content")) or ""
    return _normalize(_extract_json(content), f"openai:{model}")


def _call_gemini(text: str, rule_hints: List[str], model: str, api_key: str) -> Dict[str, Any]:
    candidate_models = [model]
    for alt in ["gemini-3.6-flash", "gemini-2.0-flash", "gemini-1.5-flash", "gemini-1.5-pro"]:
        if alt not in candidate_models:
            candidate_models.append(alt)

    last_err = None
    for target_model in candidate_models:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{target_model}:generateContent?key={api_key}"
        )
        try:
            data = _http_json(
                url,
                {
                    "contents": [{"parts": [{"text": _build_prompt(text, rule_hints)}]}],
                    "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
                },
            )
            parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [{}])
            content = parts[0].get("text") or ""
            if content:
                return _normalize(_extract_json(content), f"gemini:{target_model}")
        except Exception as exc:
            last_err = exc
    raise last_err or RuntimeError("Gemini API call failed for all model candidates")


def contextual_heuristic_analysis(text: str, rule_hints: Optional[List[str]] = None) -> Dict[str, Any]:
    raw = str(text or "")
    lower = raw.lower()
    indicators: List[str] = []
    score = 8
    rule_hints = rule_hints or []

    # 1. Zero-width character obfuscation / Unicode spoofing check
    if re.search(r"[\u200B-\u200D\uFEFF\u202A-\u202E]", raw):
        score += 22
        indicators.append("zero-width / unicode obfuscation detected")

    # 2. Typosquatting / Homograph cues
    if re.search(r"\b(g00gle|paypaI|rncrosoft|micros0ft|appIe|amaz0n|0ffice365|secur1ty|bank1ng)\b", raw, flags=re.I):
        score += 24
        indicators.append("homograph / typosquatting brand spoofing")

    # 3. Urgency & Pressure language
    urgency_hits = len(
        re.findall(
            r"\b(urgent|immediately|final warning|act now|within \d+\s*hours?|account will be|suspended|locked|termination notice)\b",
            raw,
            flags=re.I,
        )
    )
    if urgency_hits:
        score += min(28, 12 + urgency_hits * 6)
        indicators.append("spoofed urgency & pressure language")

    # 4. Social Engineering lure keywords
    se_hits = len(
        re.findall(
            r"\b(verify|confirm|click here|reset password|update payment|unusual activity|secure your account|action required|claim reward)\b",
            raw,
            flags=re.I,
        )
    )
    if se_hits:
        score += min(24, 8 + se_hits * 5)
        indicators.append("social engineering action bait")

    # 5. Brand impersonation + Security lure
    brands = ["paypal", "microsoft", "google", "apple", "amazon", "bank", "irs", "netflix", "dhl", "fedex", "binance", "meta", "facebook"]
    brand_hit = next((brand for brand in brands if brand in lower), "")
    if brand_hit and re.search(r"(suspended|verify|security|locked|unusual|confirm|restricted)", raw, flags=re.I):
        score += 18
        indicators.append(f"brand impersonation ({brand_hit})")

    # 6. Outbound links & High-risk TLD analysis (PhishTank/OpenPhish features)
    links = re.findall(r"https?://[^\s)]+", raw, flags=re.I)
    if links:
        score += min(16, len(links) * 5)
        indicators.append("high outbound link density" if len(links) > 2 else "suspicious outbound link")
        spoofed = any(
            re.search(r"\.(xyz|top|tk|ml|ga|cf|click|info|work|zip|mov|monster|beauty|rest)\b", link, flags=re.I)
            or re.search(r"(\d{1,3}\.){3}\d{1,3}", link)
            or re.search(r"bit\.ly|tinyurl|t\.co|is\.gd|cutt\.ly", link, flags=re.I)
            for link in links
        )
        if spoofed:
            score += 18
            indicators.append("high-risk TLD or obfuscated link domain")

    # 7. BEC (Business Email Compromise) / Credential & Wire Transfer harvest intent
    if re.search(r"\b(password|ssn|social security|credit card|otp|one-time code|wire transfer|gift card|direct deposit|payroll)\b", raw, flags=re.I):
        score += 20
        indicators.append("BEC / credential or payment harvest intent")

    # 8. Generic greeting cue
    if re.search(r"\b(dear customer|valued member|account holder|dear user|undisclosed recipients)\b", raw, flags=re.I):
        score += 8
        indicators.append("generic greeting (spoofing cue)")

    score = _clamp_int(score)
    unique = list(dict.fromkeys(indicators))
    is_phishing = score >= 55
    if is_phishing:
        explanation = (
            f"Contextual analysis flagged this message as likely phishing (risk {score}%). "
            f"Detected patterns: {', '.join(unique) or 'combined social-engineering cues'}. "
            "The tone and requests align with common credential-theft or account-takeover campaigns."
        )
    elif score >= 35:
        explanation = (
            f"Contextual analysis marks this message as suspicious (risk {score}%). "
            + (f"Weak indicators: {', '.join(unique)}. " if unique else "")
            + "Verify the sender through a trusted channel before taking any action."
        )
    else:
        explanation = (
            f"Contextual analysis considers this message comparatively safe (risk {score}%). "
            "No strong social-engineering, urgency, spoofing, or credential-harvest patterns were found. "
            "Still avoid clicking unexpected links if the source is unfamiliar."
        )
    return _normalize(
        {
            "risk_score": score,
            "is_phishing": is_phishing,
            "threat_indicators": unique,
            "explanation": explanation,
        },
        "local-contextual",
    )


def analyze_email_with_llm(text: str, rule_hints: Optional[List[str]] = None) -> Dict[str, Any]:
    rule_hints = rule_hints or []
    provider = (os.getenv("LLM_PROVIDER") or "auto").lower()
    openai_key = os.getenv("OPENAI_API_KEY") or ""
    gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
    openai_model = os.getenv("OPENAI_MODEL") or "gpt-4o-mini"
    gemini_model = os.getenv("GEMINI_MODEL") or "gemini-3.6-flash"
    errors: List[str] = []

    def try_openai() -> Dict[str, Any]:
        if not openai_key:
            raise RuntimeError("OPENAI_API_KEY not set")
        return _call_openai(text, rule_hints, openai_model, openai_key)

    def try_gemini() -> Dict[str, Any]:
        if not gemini_key:
            raise RuntimeError("GEMINI_API_KEY not set")
        return _call_gemini(text, rule_hints, gemini_model, gemini_key)

    try:
        if provider == "openai":
            return try_openai()
        if provider == "gemini":
            return try_gemini()
        if openai_key:
            try:
                return try_openai()
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        if gemini_key:
            try:
                return try_gemini()
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc))

    fallback = contextual_heuristic_analysis(text, rule_hints)
    if errors:
        fallback["llm_warning"] = errors[0]
    return fallback
