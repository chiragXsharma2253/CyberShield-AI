"""CyberShield AI threat intelligence and heuristic analysis engines."""

from __future__ import annotations

import base64
import ipaddress
import math
import re
from typing import Any
from urllib.parse import urlparse

import requests

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".click",
    ".work", ".support", ".zip", ".mov", ".rest", ".cam", ".icu",
}

PHISHING_URL_KEYWORDS = (
    "login", "verify", "secure", "account", "update", "banking", "signin",
    "confirm", "wallet", "suspend", "unlock", "password", "billing", "paypal",
)

PHISHING_EMAIL_KEYWORDS = (
    "urgent", "verify your account", "suspended", "immediately", "click here",
    "wire transfer", "gift card", "password expired", "unauthorized login",
    "confirm your identity", "limited time", "act now", "invoice attached",
    "reset your password", "security alert",
)

COMMON_WEAK_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "abc123", "password123",
    "admin", "letmein", "welcome", "monkey", "dragon", "111111", "iloveyou",
}


def analyze_url_heuristics(raw_url: str) -> dict[str, Any]:
    """Evaluate a URL for phishing and structural risk indicators."""
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"https://{url}"

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        raise ValueError("Please enter a valid URL or domain name (e.g. https://example.com).")

    score = 0
    findings: list[dict[str, str]] = []

    if parsed.scheme == "http":
        score += 18
        findings.append({"severity": "medium", "detail": "Uses unencrypted HTTP instead of HTTPS."})
    else:
        findings.append({"severity": "safe", "detail": "Uses HTTPS transport."})

    # IP address in hostname
    try:
        ipaddress.ip_address(host)
        score += 35
        findings.append({"severity": "high", "detail": "Hostname is a raw IP address rather than a domain."})
    except ValueError:
        pass

    # Punycode / IDN homograph indicator
    if "xn--" in host:
        score += 30
        findings.append({"severity": "high", "detail": "Contains Punycode (xn--), often used in homograph spoofing."})

    # Excessive subdomains
    dot_count = host.count(".")
    if dot_count >= 4:
        score += 20
        findings.append({"severity": "medium", "detail": f"Deep subdomain nesting detected ({dot_count} dots)."})

    # Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 22
            findings.append({"severity": "medium", "detail": f"Uses high-risk or frequently abused TLD ({tld})."})
            break

    # '@' symbol or unusually long URL
    if "@" in url:
        score += 30
        findings.append({"severity": "high", "detail": "Contains '@' credential/redirect obfuscation in URL."})
    if len(url) > 100:
        score += 12
        findings.append({"severity": "low", "detail": f"Unusually long URL ({len(url)} characters)."})

    # Phishing keywords in path/subdomain
    combined = f"{host}{parsed.path}".lower()
    matched_kw = [kw for kw in PHISHING_URL_KEYWORDS if kw in combined]
    if matched_kw:
        score += min(25, len(matched_kw) * 8)
        findings.append({
            "severity": "medium",
            "detail": f"Contains sensitive/phishing-related keywords: {', '.join(matched_kw[:5])}.",
        })

    score = min(100, score)
    risk_level = "High Risk" if score >= 60 else "Medium Risk" if score >= 25 else "Low Risk"

    return {
        "normalized_url": url,
        "hostname": host,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
    }


def lookup_virustotal_url(url: str, api_key: str) -> dict[str, Any] | None:
    """Query VirusTotal v3 URL report if a VIRUSTOTAL_API_KEY is available."""
    if not api_key:
        return None

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        resp = requests.get(endpoint, headers={"x-apikey": api_key}, timeout=12)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "available": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        if resp.status_code == 404:
            return {"available": True, "not_indexed": True, "message": "URL not yet indexed in VirusTotal."}
        return {"available": False, "error": f"VirusTotal returned HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return {"available": False, "error": f"VirusTotal lookup failed: {exc}"}


def analyze_email_heuristics(text: str) -> dict[str, Any]:
    """Inspect email/SMS text for social engineering and phishing cues."""
    lower = text.lower()
    score = 0
    indicators: list[str] = []

    matched = [kw for kw in PHISHING_EMAIL_KEYWORDS if kw in lower]
    if matched:
        score += min(45, len(matched) * 12)
        indicators.append(f"Urgency/credential-harvesting phrases: {', '.join(matched[:6])}")

    urls = re.findall(r"https?://[^\s<>\"']+", text)
    if urls:
        score += 15
        indicators.append(f"Contains {len(urls)} embedded link(s): {', '.join(urls[:3])}")

    if re.search(r"\b(otp|pin|ssn|cvv|bank account|routing number|seed phrase)\b", lower):
        score += 30
        indicators.append("Requests highly sensitive financial or authentication secrets.")

    if text.count("!") >= 3 or sum(1 for c in text if c.isupper()) > max(20, len(text) * 0.35):
        score += 10
        indicators.append("Excessive capitalization or exclamation marks (pressure tactic).")

    score = min(100, score)
    verdict = "Likely Phishing" if score >= 55 else "Suspicious" if score >= 25 else "Low Suspicion"
    return {"risk_score": score, "verdict": verdict, "indicators": indicators, "urls_found": urls[:5]}


def audit_password(password: str) -> dict[str, Any]:
    """Audit password strength, entropy, and common weakness patterns without storing it."""
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    pool = (26 if has_lower else 0) + (26 if has_upper else 0) + (10 if has_digit else 0) + (32 if has_symbol else 0)
    entropy = round(length * math.log2(pool), 1) if pool > 0 and length > 0 else 0.0

    warnings: list[str] = []
    if password.lower() in COMMON_WEAK_PASSWORDS:
        warnings.append("Matches a commonly breached password.")
        entropy = min(entropy, 12.0)
    if length < 12:
        warnings.append("Use at least 12 characters (16+ recommended for sensitive accounts).")
    if not has_upper or not has_lower:
        warnings.append("Mix uppercase and lowercase letters.")
    if not has_digit:
        warnings.append("Include at least one number.")
    if not has_symbol:
        warnings.append("Include at least one special character (e.g. !@#$%).")
    if re.search(r"(.)\1{2,}", password):
        warnings.append("Avoid repeating the same character 3+ times in a row.")

    if entropy >= 75 and not warnings:
        strength = "Very Strong"
    elif entropy >= 55 and length >= 10:
        strength = "Strong"
    elif entropy >= 36:
        strength = "Moderate"
    else:
        strength = "Weak"

    # Rough offline GPU crack-time estimate at 10^10 guesses/sec
    guesses = (pool ** length) if pool > 0 else 1
    seconds = guesses / 1e10 / 2
    crack_time = _format_duration(seconds)

    return {
        "length": length,
        "entropy_bits": entropy,
        "strength": strength,
        "estimated_crack_time": crack_time,
        "checks": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
            "min_length_12": length >= 12,
        },
        "warnings": warnings,
    }


def _format_duration(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    if seconds < 3600:
        return f"{int(seconds // 60)} minutes"
    if seconds < 86400:
        return f"{int(seconds // 3600)} hours"
    days = seconds / 86400
    if days < 365:
        return f"{int(days)} days"
    years = days / 365.25
    if years < 1000:
        return f"{int(years)} years"
    if years < 1e6:
        return f"{years / 1e3:.1f}K years"
    if years < 1e9:
        return f"{years / 1e6:.1f}M years"
    return "Centuries (1B+ years)"


def lookup_abuseipdb(ip_str: str, api_key: str) -> dict[str, Any] | None:
    """Validate IP and optionally query AbuseIPDB v2 if ABUSEIPDB_API_KEY is configured."""
    ip_obj = ipaddress.ip_address(ip_str.strip())
    if ip_obj.is_private or ip_obj.is_loopback:
        return {
            "available": True,
            "is_private": True,
            "message": f"{ip_obj} is a private/local IP address (not routed on the public internet).",
        }
    if not api_key:
        return None

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": str(ip_obj), "maxAgeInDays": "90"},
            timeout=12,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "available": True,
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country_code": data.get("countryCode", "N/A"),
                "isp": data.get("isp", "Unknown"),
                "usage_type": data.get("usageType", "Unknown"),
            }
        return {"available": False, "error": f"AbuseIPDB returned HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        return {"available": False, "error": f"AbuseIPDB lookup failed: {exc}"}
