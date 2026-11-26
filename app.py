"""CyberShield AI - Flask Web Application & API Gateway."""

from __future__ import annotations

import ipaddress
import os
from typing import Any

from flask import Flask, jsonify, render_template, request

from services.ai_service import (
    AIServiceError,
    generate_ai_response,
    get_configured_keys,
    mask_key,
    test_single_provider,
)
from services.env_loader import load_env_file
from services.threat_intel import (
    analyze_email_heuristics,
    analyze_url_heuristics,
    audit_password,
    lookup_abuseipdb,
    lookup_virustotal_url,
)

load_env_file()

app = Flask(__name__)

MAX_INPUT_CHARS = 4000


def _get_json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {}
    return data


def _extract_overrides(data: dict[str, Any]) -> dict[str, str]:
    raw = data.get("api_keys")
    if not isinstance(raw, dict):
        return {}
    return {str(k).lower(): str(v).strip() for k, v in raw.items() if isinstance(v, str)}


@app.get("/")
def index():
    """Render the CyberShield AI dashboard."""
    return render_template("index.html")


@app.get("/api/health")
def health():
    """Return server health and masked API key configuration status."""
    keys = get_configured_keys()
    providers = {
        name: {
            "configured": bool(val),
            "masked": mask_key(val),
        }
        for name, val in keys.items()
    }
    any_ai = any(keys[p] for p in ("gemini", "groq", "openai"))
    return jsonify({
        "status": "ok",
        "ai_ready": any_ai,
        "default_provider": os.environ.get("AI_PROVIDER", "auto"),
        "providers": providers,
    })


@app.post("/api/test-keys")
def test_keys():
    """Test live connectivity for configured or session-provided API keys."""
    data = _get_json_body()
    overrides = _extract_overrides(data)
    keys = get_configured_keys(overrides)

    target = str(data.get("provider", "all")).strip().lower()
    targets = list(keys.keys()) if target == "all" else [target]

    results = {}
    for name in targets:
        if name in keys:
            results[name] = test_single_provider(name, keys[name])
    return jsonify({"results": results})


@app.post("/api/chat")
def chat():
    """CyberShield AI Chatbot endpoint."""
    data = _get_json_body()
    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify({"error": "Message cannot be empty."}), 400
    if len(message) > MAX_INPUT_CHARS:
        return jsonify({"error": f"Message exceeds {MAX_INPUT_CHARS} character limit."}), 400

    history = data.get("history") or []
    messages: list[dict[str, str]] = []
    if isinstance(history, list):
        for item in history[-10:]:
            if isinstance(item, dict) and item.get("role") in ("user", "assistant"):
                content = str(item.get("content", "")).strip()
                if content:
                    messages.append({"role": item["role"], "content": content[:2000]})
    messages.append({"role": "user", "content": message})

    preferred = str(data.get("provider", "auto")).strip().lower()
    overrides = _extract_overrides(data)

    try:
        result = generate_ai_response(
            messages=messages,
            preferred_provider=preferred,
            override_keys=overrides,
        )
        return jsonify(result)
    except AIServiceError as exc:
        return jsonify({"error": exc.message, "provider": exc.provider}), exc.status_code


@app.post("/api/scan-url")
def scan_url():
    """Analyze a URL using heuristics, optional VirusTotal API, and optional AI explanation."""
    data = _get_json_body()
    raw_url = str(data.get("url", "")).strip()
    if not raw_url:
        return jsonify({"error": "Please enter a URL to scan."}), 400
    if len(raw_url) > 1000:
        return jsonify({"error": "URL is too long."}), 400

    try:
        heuristics = analyze_url_heuristics(raw_url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    overrides = _extract_overrides(data)
    keys = get_configured_keys(overrides)
    vt_result = lookup_virustotal_url(heuristics["normalized_url"], keys.get("virustotal", ""))

    ai_summary = None
    ai_error = None
    preferred = str(data.get("provider", "auto")).strip().lower()
    if any(keys[p] for p in ("gemini", "groq", "openai")):
        prompt = (
            f"Analyze this URL security scan:\n"
            f"- URL: {heuristics['normalized_url']}\n"
            f"- Heuristic Risk Score: {heuristics['risk_score']}/100 ({heuristics['risk_level']})\n"
            f"- Heuristic Findings: {heuristics['findings']}\n"
            f"- VirusTotal: {vt_result}\n\n"
            f"Provide a concise 3-bullet verdict and safety recommendation for an everyday user."
        )
        try:
            ai_res = generate_ai_response(
                messages=[{"role": "user", "content": prompt}],
                preferred_provider=preferred,
                override_keys=overrides,
            )
            ai_summary = ai_res
        except AIServiceError as exc:
            ai_error = exc.message

    return jsonify({
        "heuristics": heuristics,
        "virustotal": vt_result,
        "ai_analysis": ai_summary,
        "ai_error": ai_error,
    })


@app.post("/api/analyze-email")
def analyze_email():
    """Analyze suspicious email or SMS text for phishing indicators."""
    data = _get_json_body()
    text = str(data.get("text", "")).strip()
    if not text:
        return jsonify({"error": "Please paste the email or message text to analyze."}), 400
    if len(text) > MAX_INPUT_CHARS:
        return jsonify({"error": f"Text exceeds {MAX_INPUT_CHARS} character limit."}), 400

    heuristics = analyze_email_heuristics(text)
    overrides = _extract_overrides(data)
    keys = get_configured_keys(overrides)
    preferred = str(data.get("provider", "auto")).strip().lower()

    ai_summary = None
    ai_error = None
    if any(keys[p] for p in ("gemini", "groq", "openai")):
        prompt = (
            "Evaluate the following email/SMS message for phishing or social engineering risk. "
            "Highlight red flags, attacker intent, and what the recipient should do.\n\n"
            f"Heuristic score: {heuristics['risk_score']}/100 ({heuristics['verdict']})\n"
            f"Message:\n\"\"\"\n{text[:2500]}\n\"\"\""
        )
        try:
            ai_summary = generate_ai_response(
                messages=[{"role": "user", "content": prompt}],
                preferred_provider=preferred,
                override_keys=overrides,
            )
        except AIServiceError as exc:
            ai_error = exc.message

    return jsonify({
        "heuristics": heuristics,
        "ai_analysis": ai_summary,
        "ai_error": ai_error,
    })


@app.post("/api/check-password")
def check_password():
    """Audit password strength and entropy (never stored or logged)."""
    data = _get_json_body()
    password = data.get("password", "")
    if not isinstance(password, str) or not password:
        return jsonify({"error": "Please enter a password to audit."}), 400
    if len(password) > 256:
        return jsonify({"error": "Password exceeds maximum length of 256 characters."}), 400

    return jsonify(audit_password(password))


@app.post("/api/analyze-ip")
def analyze_ip():
    """Check IP reputation via AbuseIPDB (if configured) and AI threat assessment."""
    data = _get_json_body()
    ip_str = str(data.get("ip", "")).strip()
    context = str(data.get("context", "")).strip()
    if not ip_str:
        return jsonify({"error": "Please enter an IPv4 or IPv6 address."}), 400

    try:
        ipaddress.ip_address(ip_str)
    except ValueError:
        return jsonify({"error": "Invalid IPv4 or IPv6 address format."}), 400

    overrides = _extract_overrides(data)
    keys = get_configured_keys(overrides)
    abuse_result = lookup_abuseipdb(ip_str, keys.get("abuseipdb", ""))
    preferred = str(data.get("provider", "auto")).strip().lower()

    ai_summary = None
    ai_error = None
    if any(keys[p] for p in ("gemini", "groq", "openai")):
        prompt = (
            f"Provide a defensive cybersecurity assessment for IP address {ip_str}.\n"
            f"AbuseIPDB data: {abuse_result}\n"
            f"Additional log context: {context[:1000] if context else 'None provided'}\n"
            "Explain potential risks and recommended firewall/SOC actions."
        )
        try:
            ai_summary = generate_ai_response(
                messages=[{"role": "user", "content": prompt}],
                preferred_provider=preferred,
                override_keys=overrides,
            )
        except AIServiceError as exc:
            ai_error = exc.message

    return jsonify({
        "ip": ip_str,
        "abuseipdb": abuse_result,
        "ai_analysis": ai_summary,
        "ai_error": ai_error,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
