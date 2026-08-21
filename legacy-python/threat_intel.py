"""Dynamic URL/domain extraction + live reputation / web search intel."""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

OFFICIAL_BRAND_DOMAINS = {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "accounts.google.com", "youtube.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "aws.amazon.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "bank": [],
}

RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov", "country", "work"}


def extract_urls(text: str) -> List[str]:
    raw = str(text or "")
    found = re.findall(r"https?://[^\s<>\"'`)\]},]+", raw, flags=re.I)
    bare = re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"'`)\]},]*)?", raw, flags=re.I)
    urls: List[str] = []
    for item in found:
        urls.append(re.sub(r"[.,;:!?)\]}>]+$", "", item))
    for item in bare:
        if re.match(r"^https?:", item, flags=re.I):
            continue
        if re.search(r"\.(png|jpe?g|gif|css|js)$", item, flags=re.I):
            continue
        urls.append("https://" + re.sub(r"[.,;:!?)\]}>]+$", "", item))
    # preserve order, unique
    out: List[str] = []
    for u in urls:
        if u not in out:
            out.append(u)
    return out[:8]


def extract_hostname(url_or_host: str) -> str:
    value = str(url_or_host or "")
    try:
        with_proto = value if re.match(r"^https?://", value, flags=re.I) else f"https://{value}"
        host = urllib.parse.urlparse(with_proto).hostname or ""
        return host.lower().removeprefix("www.")
    except Exception:  # noqa: BLE001
        return value.lower().removeprefix("www.").split("/")[0]


def _is_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def analyze_url_patterns(url: str) -> Dict[str, Any]:
    hostname = extract_hostname(url)
    uses_http = bool(re.match(r"^http://", url, flags=re.I))
    is_ip = _is_ip(hostname)
    labels = [part for part in hostname.split(".") if part]
    tld = labels[-1] if labels else ""
    hyphen_count = hostname.count("-")
    brand_hints = []
    for brand in OFFICIAL_BRAND_DOMAINS:
        if brand in hostname or any(brand in label for label in labels):
            brand_hints.append(brand)

    spoof_signals: List[str] = []
    if uses_http:
        spoof_signals.append("uses_insecure_http")
    if is_ip:
        spoof_signals.append("raw_ip_host")
    if tld in RISKY_TLDS:
        spoof_signals.append(f"risky_tld_{tld}")
    if hyphen_count >= 2:
        spoof_signals.append("many_hyphens")
    if len(hostname) > 40:
        spoof_signals.append("very_long_hostname")
    if re.search(r"login|verify|secure|account|update|wallet|signin", url, flags=re.I):
        spoof_signals.append("credential_lure_path")

    official_match = None
    for brand in brand_hints:
        allowed = OFFICIAL_BRAND_DOMAINS.get(brand) or []
        exact = any(hostname == d or hostname.endswith(f".{d}") for d in allowed)
        if not exact and allowed:
            spoof_signals.append(f"brand_name_without_official_domain:{brand}")
        elif exact:
            official_match = brand

    return {
        "url": url,
        "hostname": hostname,
        "protocol": "http" if uses_http else "https",
        "isIp": is_ip,
        "tld": tld,
        "brandHints": brand_hints,
        "officialMatch": official_match,
        "spoofSignals": spoof_signals,
    }


def dns_lookup(hostname: str) -> Dict[str, Any]:
    if not hostname or _is_ip(hostname):
        return {"hostname": hostname, "a": [hostname] if hostname and _is_ip(hostname) else [], "error": None}
    try:
        infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET)
        addrs = []
        for info in infos:
            ip = info[4][0]
            if ip not in addrs:
                addrs.append(ip)
        return {"hostname": hostname, "a": addrs[:5], "error": None}
    except OSError as exc:
        return {"hostname": hostname, "a": [], "error": str(exc)}


def _http_json(url: str, payload: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None, method: str = "GET"):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers=headers or {"Content-Type": "application/json", "User-Agent": "AI-Phishing-Detector/1.0"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.loads(response.read().decode("utf-8"))


def search_tavily(query: str, api_key: str) -> Dict[str, Any]:
    data = _http_json(
        "https://api.tavily.com/search",
        {
            "api_key": api_key,
            "query": query,
            "search_depth": "basic",
            "include_answer": True,
            "max_results": 5,
        },
        method="POST",
    )
    return {
        "provider": "tavily",
        "answer": data.get("answer") or "",
        "results": [
            {
                "title": row.get("title"),
                "url": row.get("url"),
                "content": str(row.get("content") or "")[:280],
            }
            for row in (data.get("results") or [])[:5]
        ],
    }


def search_duckduckgo(query: str) -> Dict[str, Any]:
    url = "https://api.duckduckgo.com/?" + urllib.parse.urlencode(
        {"q": query, "format": "json", "no_html": 1, "skip_disambig": 1}
    )
    data = _http_json(url, headers={"User-Agent": "AI-Phishing-Detector/1.0"})
    related = []
    for topic in data.get("RelatedTopics") or []:
        items = topic.get("Topics") or [topic]
        for item in items:
            if item.get("Text") and item.get("FirstURL"):
                related.append(
                    {
                        "title": item["Text"][:120],
                        "url": item["FirstURL"],
                        "content": item["Text"][:280],
                    }
                )
            if len(related) >= 5:
                break
        if len(related) >= 5:
            break
    return {"provider": "duckduckgo", "answer": data.get("AbstractText") or "", "results": related}


def live_search_for_domain(hostname: str) -> Dict[str, Any]:
    query = f'"{hostname}" phishing OR scam OR spoof OR "credential theft" OR malware'
    errors: List[str] = []
    tavily_key = os.getenv("TAVILY_API_KEY") or ""
    if tavily_key:
        try:
            return search_tavily(query, tavily_key)
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    try:
        return search_duckduckgo(query)
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc))
    return {
        "provider": "unavailable",
        "answer": "",
        "results": [],
        "warning": errors[0] if errors else "No live web search provider available",
    }


def _collect_corpus(message: str, linked_scan: Optional[dict], extra_context: Optional[dict]) -> str:
    parts = [str(message or "")]
    for scan in [linked_scan, extra_context]:
        if not scan:
            continue
        parts.append(str(scan.get("explanation") or ""))
        parts.append(" ".join(scan.get("threat_indicators") or []))
        parts.append(" ".join(scan.get("reasons") or []))
        parts.append(" ".join(str((f or {}).get("name") if isinstance(f, dict) else f) for f in (scan.get("features") or [])))
    return "\n".join(parts)


def gather_threat_intelligence(
    message: str,
    linked_scan: Optional[Dict[str, Any]] = None,
    extra_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    corpus = _collect_corpus(message, linked_scan, extra_context)
    urls = extract_urls(corpus)
    pattern_analyses = [analyze_url_patterns(url) for url in urls]
    hostnames: List[str] = []
    for row in pattern_analyses:
        host = row.get("hostname")
        if host and host not in hostnames:
            hostnames.append(host)
    hostnames = hostnames[:5]

    dns_results = [dns_lookup(host) for host in hostnames]
    web_intel = [{"hostname": host, "search": live_search_for_domain(host)} for host in hostnames[:3]]

    scan_summary = None
    if linked_scan:
        risk = linked_scan.get("risk_score") if isinstance(linked_scan.get("risk_score"), (int, float)) else linked_scan.get("score")
        scan_summary = {
            "id": linked_scan.get("id"),
            "scanType": linked_scan.get("scanType"),
            "prediction": linked_scan.get("prediction"),
            "is_phishing": linked_scan.get("is_phishing"),
            "risk_score": risk,
            "confidence": linked_scan.get("confidence"),
            "level": linked_scan.get("level"),
            "threat_indicators": linked_scan.get("threat_indicators") or [],
            "explanation": linked_scan.get("explanation") or "",
            "features": (linked_scan.get("features") or [])[:12],
        }

    return {
        "extracted_urls": urls,
        "pattern_analyses": pattern_analyses,
        "dns": dns_results,
        "web_intelligence": web_intel,
        "linked_scan": scan_summary,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
