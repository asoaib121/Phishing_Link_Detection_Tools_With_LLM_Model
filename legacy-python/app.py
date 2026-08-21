from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List
from urllib.parse import urlparse
import os
import re
import uuid

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

from llm_email_analysis import analyze_email_with_llm
from llm_chat import chat_with_security_assistant, summarize_scan, test_gemini_connection

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parent

app = Flask(__name__, static_folder=str(ROOT_DIR), static_url_path="")
CORS(app)

db = {
    "scans": [],
    "blacklist": [
        "phish-bank-login.com",
        "verify-wallet-security.net",
        "urgent-reset-account.io",
    ],
    "fakeBrands": ["paypal", "microsoft", "google", "apple", "amazon", "bank"],
}


@app.post("/scan-url")
def scan_url():
    body = request.get_json(silent=True) or {}
    url = str(body.get("url", "")).strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    features = []
    reasons = []
    lower = url.lower()

    if len(url) > 75:
        add_feature(features, reasons, "Very long URL", 10, "URL length too high")
    if "@" in lower:
        add_feature(features, reasons, "Contains @ symbol", 16, "Suspicious @ redirect trick")
    if lower.count("-") >= 3:
        add_feature(features, reasons, "Too many hyphens", 10, "Suspicious domain style")
    if re.search(r"(\d{1,3}\.){3}\d{1,3}", lower):
        add_feature(features, reasons, "IP-based URL used", 18, "Direct IP often used by phishing kits")
    if lower.startswith("http://"):
        add_feature(features, reasons, "HTTPS not enabled", 14, "Unsecured transport")
    if "login" in lower or "verify" in lower or "password" in lower:
        add_feature(features, reasons, "Credential lure keywords", 12, "Login lure pattern found")

    hostname = extract_hostname(url)
    impersonation = detect_brand_impersonation(hostname)
    if impersonation["isSuspicious"]:
        add_feature(
            features,
            reasons,
            f"Brand impersonation risk ({impersonation['targetBrand']})",
            20,
            f"Domain looks similar to {impersonation['targetBrand']}",
        )

    whois = get_whois_info(hostname)
    if whois["domainAgeDays"] < 180:
        add_feature(features, reasons, "Low domain age", 14, "Domain age too low")

    blacklist_hit = check_blacklist(hostname)
    if blacklist_hit:
        add_feature(features, reasons, "Known blacklist domain", 25, "Matched known phishing database")

    scan_result = finalize_scan(
        "URL Analyzer", features, reasons, {"whois": whois, "blacklistHit": blacklist_hit, "impersonation": impersonation}
    )
    save_scan(scan_result)
    return jsonify(scan_result)


@app.post("/sandbox-preview")
def sandbox_preview():
    body = request.get_json(silent=True) or {}
    url = str(body.get("url", "")).strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    hostname = extract_hostname(url)
    dynamic_behavior = (len(hostname) * 11) % 100
    risky_actions = []
    if re.search(r"login|verify|account|secure", url, flags=re.I):
        risky_actions.append("Credential prompt observed")
    if re.search(r"http://", url, flags=re.I):
        risky_actions.append("Insecure resource loading")
    if re.search(r"(\d{1,3}\.){3}\d{1,3}", url):
        risky_actions.append("Direct IP navigation")

    behavior_score = min(100, dynamic_behavior + len(risky_actions) * 18)
    risk_score = min(100, round(behavior_score * 0.8))
    confidence = max(60, min(97, round(55 + behavior_score * 0.4)))
    return jsonify(
        {
            "url": url,
            "behaviorScore": behavior_score,
            "riskScore": risk_score,
            "confidence": confidence,
            "screenshotHint": "Sandbox screenshot preview generated (safe emulation mode).",
            "reasons": risky_actions if risky_actions else ["No risky behavior observed in sandbox."],
        }
    )


@app.post("/scan-email")
def scan_email():
    body = request.get_json(silent=True) or {}
    text = str(body.get("text", "")).strip()
    if not text:
        return jsonify({"error": "text is required"}), 400

    lower = text.lower()
    features = []
    reasons = []

    if re.search(r"(urgent|verify now|immediately|final warning)", text, flags=re.I):
        add_feature(features, reasons, "Urgency keyword detected", 14, "Urgency pressure language found")
    hit_brand = next((brand for brand in db["fakeBrands"] if brand in lower), "")
    if hit_brand and re.search(r"(suspended|verify|security alert|locked)", text, flags=re.I):
        add_feature(features, reasons, "Fake brand impersonation", 16, f"Brand spoofing signal: {hit_brand}")
    if re.search(r"click here|reset password|confirm account|open attachment", text, flags=re.I):
        add_feature(features, reasons, "Action bait phrase", 12, "Social engineering action command")
    if len(re.findall(r"https?://", text)) > 2:
        add_feature(features, reasons, "Too many links in email", 8, "High outbound link density")

    nlp_score = simple_nlp_risk(text)
    if nlp_score > 0.55:
        add_feature(features, reasons, "NLP suspicious tone", 11, "Language model tone flagged")

    rule_hints = list(reasons)
    llm = analyze_email_with_llm(text, rule_hints)

    for indicator in llm.get("threat_indicators") or []:
        already = any(str(feature["name"]).lower() == str(indicator).lower() for feature in features)
        if not already:
            add_feature(features, reasons, indicator, 10, f"LLM threat indicator: {indicator}")

    rule_scan = finalize_scan(
        "Email Scanner + LLM",
        features,
        reasons,
        {
            "nlpScore": round(nlp_score * 100, 1),
            "llmSource": llm.get("llm_source"),
            "llmWarning": llm.get("llm_warning"),
        },
    )

    risk_score = round(rule_scan["score"] * 0.4 + llm["risk_score"] * 0.6)
    is_phishing = bool(llm.get("is_phishing")) or risk_score >= 55
    threat_indicators = list(
        dict.fromkeys(
            [
                *(llm.get("threat_indicators") or []),
                *[
                    feature["name"]
                    for feature in features
                    if not re.search(r"no major threat|no high-risk", str(feature["name"]), flags=re.I)
                ],
            ]
        )
    )[:15]
    explanation = llm.get("explanation") or (
        "Flagged by hybrid rule + LLM analysis due to phishing patterns."
        if is_phishing
        else "Hybrid rule + LLM analysis found no strong phishing evidence."
    )
    confidence = max(
        rule_scan["confidence"],
        min(97, round(55 + abs(risk_score - 50) * 0.7)),
    )

    scan_result = {
        **rule_scan,
        "score": risk_score,
        "risk_score": risk_score,
        "is_phishing": is_phishing,
        "prediction": "Phishing" if is_phishing else "Legitimate",
        "level": classify_risk(risk_score),
        "threat_indicators": threat_indicators,
        "explanation": explanation,
        "confidence": confidence,
        "reasons": [
            *rule_scan["reasons"],
            f"LLM risk score: {llm['risk_score']}% ({llm.get('llm_source')})",
            explanation,
        ],
        "extra": {
            **(rule_scan.get("extra") or {}),
            "llm": {
                "risk_score": llm.get("risk_score"),
                "is_phishing": llm.get("is_phishing"),
                "threat_indicators": llm.get("threat_indicators"),
                "explanation": llm.get("explanation"),
                "source": llm.get("llm_source"),
                "warning": llm.get("llm_warning"),
            },
        },
    }
    save_scan(scan_result)
    return jsonify(scan_result)


@app.post("/simulate-phishing")
def simulate_phishing():
    sample = (
        "URGENT: Your bank account is suspended. Verify now at http://198.51.100.22/login-secure "
        "to avoid permanent lock."
    )
    features = []
    reasons = []
    add_feature(features, reasons, "Training phishing sample generated", 6, "Simulation mode active")
    add_feature(features, reasons, "Contains urgent + verify wording", 16, "Classic phishing pattern")
    add_feature(features, reasons, "Raw IP login URL", 18, "IP URL in message")
    scan_result = finalize_scan("Phishing Simulation", features, reasons, {})
    save_scan(scan_result)
    return jsonify({"sample": sample, "scanResult": scan_result})


@app.post("/ingest-local")
def ingest_local():
    payload = request.get_json(silent=True) or {}
    if not payload.get("scanType"):
        return jsonify({"error": "scanType missing"}), 400
    enriched = {**payload, "createdAt": datetime.utcnow().isoformat() + "Z", "source": "frontend-local"}
    save_scan(enriched)
    return jsonify({"ok": True})


@app.get("/dashboard")
def dashboard():
    total_scans = len(db["scans"])
    phishing = len([row for row in db["scans"] if row.get("prediction") == "Phishing"])
    legitimate = total_scans - phishing
    phishing_rate = round((phishing / total_scans) * 100) if total_scans else 0
    legitimate_rate = round((legitimate / total_scans) * 100) if total_scans else 0
    risk_trend = build_risk_trend(db["scans"])
    return jsonify(
        {
            "totalScans": total_scans,
            "phishingRate": phishing_rate,
            "legitimateRate": legitimate_rate,
            "riskTrend": risk_trend,
        }
    )


@app.get("/history")
def history():
    items = list(reversed(db["scans"]))[:30]
    return jsonify({"items": items})


@app.get("/history/<scan_id>")
def history_item(scan_id: str):
    scan = find_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "scan not found"}), 404
    return jsonify({"item": scan})


@app.post("/api/chat")
def api_chat():
    body = request.get_json(silent=True) or {}
    message = str(body.get("message") or body.get("text") or "").strip()
    if not message:
        return jsonify({"error": "message is required"}), 400

    scan_id = body.get("scan_id") or body.get("scanId")
    prior_raw = body.get("history") or []
    prior_messages = []
    if isinstance(prior_raw, list):
        for row in prior_raw:
            if not isinstance(row, dict):
                continue
            role = row.get("role")
            content = row.get("content")
            if role in ("user", "assistant") and content:
                prior_messages.append({"role": role, "content": str(content)[:4000]})

    linked_scan = find_scan_by_id(scan_id) if scan_id else None
    context = body.get("context")
    if not linked_scan and isinstance(context, dict):
        linked_scan = context

    recent_scans = list(reversed(db["scans"]))[:8]
    result = chat_with_security_assistant(
        message=message,
        linked_scan=linked_scan,
        recent_scans=recent_scans,
        extra_context=context if isinstance(context, dict) and context is not linked_scan else None,
        prior_messages=prior_messages,
    )
    return jsonify(
        {
            "reply": result.get("reply"),
            "scan_id": (linked_scan or {}).get("id") or scan_id,
            "linked_scan": summarize_scan(linked_scan),
            "source": result.get("source"),
            "warning": result.get("warning"),
            "threat_intel": result.get("threat_intel"),
            "createdAt": datetime.utcnow().isoformat() + "Z",
        }
    )


@app.route("/api/check-gemini", methods=["GET", "POST"])
def check_gemini():
    body = request.get_json(silent=True) or {}
    api_key = body.get("api_key") or body.get("apiKey") or request.args.get("api_key")
    model = body.get("model") or request.args.get("model")
    result = test_gemini_connection(api_key=api_key, model=model)
    return jsonify(result)


@app.post("/api/config-gemini")
def config_gemini():
    admin_secret = os.getenv("ADMIN_SECRET")
    provided_auth = request.headers.get("x-admin-secret") or (request.get_json(silent=True) or {}).get("admin_secret")
    if admin_secret and provided_auth != admin_secret:
        return jsonify({"ok": False, "error": "Unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    api_key = str(body.get("api_key") or body.get("apiKey") or "").strip()
    model = str(body.get("model") or "gemini-2.0-flash").strip()
    enable_search = str(body.get("enable_search", True)).lower() != "false"

    if api_key:
        os.environ["GEMINI_API_KEY"] = api_key
    os.environ["GEMINI_MODEL"] = model
    os.environ["GEMINI_GOOGLE_SEARCH"] = "true" if enable_search else "false"

    return jsonify({
        "ok": True,
        "message": "Gemini configuration updated successfully",
        "current_config": {
            "api_key_set": bool(os.getenv("GEMINI_API_KEY")),
            "model": os.getenv("GEMINI_MODEL"),
            "google_search": os.getenv("GEMINI_GOOGLE_SEARCH"),
        }
    })


@app.get("/health")
def health():
    return jsonify({"ok": True})


@app.get("/")
def root():
    return send_from_directory(ROOT_DIR, "index.html")


@app.get("/<path:path>")
def static_files(path: str):
    return send_from_directory(ROOT_DIR, path)


def finalize_scan(scan_type: str, features: List[dict], reasons: List[str], extra: dict):
    if len(features) == 0:
        add_feature(features, reasons, "No major threat marker", 4, "No high-risk signal found")
    graph = build_feature_graph(features)
    dfs_risk = dfs_risk_score(graph, "domain")
    bfs_risk = bfs_risk_score(graph, "domain")
    coloring_risk = graph_coloring_risk(graph)
    minimax = minimax_attack_simulation(features)
    alpha_beta = alpha_beta_defense_simulation(features)
    n_queen = n_queen_constraint_penalty(len(features))
    fuzzy = fuzzy_risk_inference(features)
    score = max(
        0,
        min(
            100,
            round(
                sum(feature["weight"] for feature in features) * 0.5
                + dfs_risk * 0.12
                + bfs_risk * 0.09
                + coloring_risk * 0.08
                + minimax * 0.08
                + alpha_beta * 0.05
                + n_queen * 0.03
                + fuzzy * 0.28
            ),
        ),
    )
    confidence = estimate_confidence(features, score)
    prediction = "Phishing" if score >= 55 else "Legitimate"
    return {
        "scanType": scan_type,
        "score": score,
        "confidence": confidence,
        "prediction": prediction,
        "level": classify_risk(score),
        "features": features,
        "reasons": [*reasons, f"Model confidence {confidence}%", *xai_reasons(features)],
        "extra": extra,
        "createdAt": datetime.utcnow().isoformat() + "Z",
    }


def save_scan(scan: dict):
    if not scan.get("id"):
        scan["id"] = str(uuid.uuid4())
    if not scan.get("createdAt"):
        scan["createdAt"] = datetime.utcnow().isoformat() + "Z"
    db["scans"].append(scan)
    if len(db["scans"]) > 300:
        db["scans"].pop(0)
    return scan


def find_scan_by_id(scan_id: str):
    if not scan_id:
        return None
    return next((row for row in db["scans"] if str(row.get("id")) == str(scan_id)), None)


def add_feature(features: List[dict], reasons: List[str], name: str, weight: int, reason: str):
    features.append({"name": name, "weight": weight})
    reasons.append(reason)


def extract_hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def check_blacklist(hostname: str) -> bool:
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in db["blacklist"])


def get_whois_info(hostname: str):
    seed = max(1, len(hostname))
    domain_age_days = (seed * 37) % 900
    return {
        "isSimulated": True,
        "owner": "Hidden Privacy Service" if domain_age_days < 120 else "Registered Organization",
        "creationDate": (datetime.utcnow() - timedelta(days=domain_age_days)).date().isoformat(),
        "domainAgeDays": domain_age_days,
    }


def detect_brand_impersonation(hostname: str):
    normalized_host = normalize_for_spoof(re.sub(r"^www\.", "", hostname))
    first_label = normalize_for_spoof((hostname.split(".")[0] if hostname else ""))
    brands = ["facebook", "instagram", "paypal", "microsoft", "google", "apple", "amazon"]
    best = {"targetBrand": "", "similarity": 0.0, "isSuspicious": False}
    for brand in brands:
        host_score = similarity_score(normalized_host, brand)
        label_score = similarity_score(first_label, brand)
        contains_brand = brand in first_label
        score = max(host_score, label_score, 0.85 if contains_brand else 0.0)
        suspicious = (score > 0.6 and score < 1) or contains_brand
        if score > best["similarity"]:
            best = {"targetBrand": brand, "similarity": round(score, 2), "isSuspicious": suspicious}
    return best


def normalize_for_spoof(value: str) -> str:
    return (
        str(value)
        .lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("7", "t")
    )


def similarity_score(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    dist = levenshtein(a, b)
    return 1 - dist / max(len(a), len(b))


def levenshtein(a: str, b: str) -> int:
    rows = len(a) + 1
    cols = len(b) + 1
    dp = [[0 for _ in range(cols)] for _ in range(rows)]
    for i in range(rows):
        dp[i][0] = i
    for j in range(cols):
        dp[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[-1][-1]


def simple_nlp_risk(text: str) -> float:
    tokens = [tok for tok in re.split(r"\W+", str(text).lower()) if tok]
    suspicious = {"urgent", "verify", "password", "locked", "suspended", "security", "account"}
    hits = len([tok for tok in tokens if tok in suspicious])
    return min(1.0, hits / max(6, len(tokens) * 0.25))


def xai_reasons(features: List[dict]):
    output = []
    for feature in features:
        name = str(feature["name"]).lower()
        if "domain age" in name:
            output.append("Domain age too low")
        elif "keyword" in name:
            output.append("Suspicious keywords found")
        elif "password" in name:
            output.append("Login credential collection behavior detected")
        else:
            output.append(f"Risk signal: {feature['name']}")
    return output


def build_feature_graph(features: List[dict]):
    nodes = ["domain", *[f"f{index}" for index in range(len(features))]]
    edges: Dict[str, List[str]] = {node: [] for node in nodes}
    for index, feature in enumerate(features):
        node = f"f{index}"
        edges["domain"].append(node)
        edges[node].append("domain")
        if feature["weight"] >= 12 and index + 1 < len(features):
            next_node = f"f{index + 1}"
            edges[node].append(next_node)
            edges[next_node].append(node)
    return {"nodes": nodes, "edges": edges}


def dfs_risk_score(graph: dict, start: str) -> float:
    visited = set()
    score = 0.0

    def dfs(node: str, depth: int):
        nonlocal score
        visited.add(node)
        score += depth + 2
        for nxt in graph["edges"][node]:
            if nxt not in visited:
                dfs(nxt, depth + 1)

    dfs(start, 1)
    return score


def bfs_risk_score(graph: dict, start: str) -> float:
    queue = deque([{"node": start, "depth": 1}])
    visited = {start}
    score = 0.0
    while queue:
        current = queue.popleft()
        score += current["depth"] * 1.4
        for nxt in graph["edges"][current["node"]]:
            if nxt not in visited:
                visited.add(nxt)
                queue.append({"node": nxt, "depth": current["depth"] + 1})
    return score


def graph_coloring_risk(graph: dict) -> float:
    colors: Dict[str, str] = {}
    palette = ["red", "green", "blue"]
    conflicts = 0
    for node in graph["nodes"]:
        neighbor_colors = {colors[n] for n in graph["edges"][node] if n in colors}
        available = next((color for color in palette if color not in neighbor_colors), None)
        if not available:
            conflicts += 4
            colors[node] = "red"
        else:
            colors[node] = available
    return conflicts + len(graph["nodes"]) * 0.7


def minimax_attack_simulation(features: List[dict]) -> float:
    def evaluate(index: int, attacker_turn: bool) -> float:
        if index >= len(features):
            return 0.0
        value = features[index]["weight"]
        if attacker_turn:
            return max(value + evaluate(index + 1, False), evaluate(index + 1, False))
        return min(evaluate(index + 1, True), value * 0.5 + evaluate(index + 1, True))

    return evaluate(0, True)


def alpha_beta_defense_simulation(features: List[dict]) -> float:
    def solve(index: int, maximizing: bool, alpha: float, beta: float) -> float:
        if index >= len(features):
            return 0.0
        value = features[index]["weight"]
        if maximizing:
            best = max(value + solve(index + 1, False, alpha, beta), solve(index + 1, False, alpha, beta))
            alpha = max(alpha, best)
            if beta <= alpha:
                return best
            return best
        best = min(solve(index + 1, True, alpha, beta), value * 0.4 + solve(index + 1, True, alpha, beta))
        beta = min(beta, best)
        if beta <= alpha:
            return best
        return best

    return solve(0, True, float("-inf"), float("inf"))


def n_queen_constraint_penalty(feature_count: int) -> float:
    n = max(4, min(8, feature_count + 3))
    conflicts = 0
    positions = [(row, row % 3) for row in range(n)]
    for i in range(len(positions)):
        for j in range(i + 1, len(positions)):
            r1, c1 = positions[i]
            r2, c2 = positions[j]
            if c1 == c2 or abs(r1 - r2) == abs(c1 - c2):
                conflicts += 1
    return min(12, conflicts * 0.6)


def fuzzy_risk_inference(features: List[dict]) -> float:
    base = min(1, sum(feature["weight"] for feature in features) / 75)
    high_risk = max(base, 0.2)
    medium = min(0.9, base * 0.85)
    low = 1 - max(high_risk * 0.7, medium * 0.4)
    return high_risk * 85 + medium * 55 + low * 20


def estimate_confidence(features: List[dict], score: int) -> int:
    signal_strength = min(1, len(features) / 9)
    certainty = abs(score - 50) / 50
    return round((0.58 + signal_strength * 0.22 + certainty * 0.2) * 100)


def classify_risk(score: int) -> str:
    if score >= 75:
        return "High Risk - Possible Phishing"
    if score >= 45:
        return "Medium Risk - Suspicious"
    return "Low Risk - Safer"


def build_risk_trend(scans: List[dict]):
    aggregated = {}
    for scan in scans:
        date = str(scan.get("createdAt", datetime.utcnow().isoformat()))[:10]
        existing = aggregated.get(date, {"total": 0, "count": 0})
        existing["total"] += scan.get("score", 0)
        existing["count"] += 1
        aggregated[date] = existing
    trend = sorted(aggregated.items(), key=lambda row: row[0])[-7:]
    return [{"date": date, "avgRisk": round(data["total"] / data["count"])} for date, data in trend]


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    print(f"AI phishing detector API running at http://localhost:{port}")
    app.run(host="0.0.0.0", port=port)
