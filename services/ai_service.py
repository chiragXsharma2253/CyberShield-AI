"""Unified AI provider client supporting Google Gemini, OpenAI, and Groq."""

from __future__ import annotations

import os
from typing import Any

import requests

CYBERSHIELD_SYSTEM_PROMPT = (
    "You are CyberShield AI, an expert cybersecurity analyst and educator. "
    "Help users identify phishing, malicious URLs, social engineering, insecure passwords, "
    "network threats, and software vulnerabilities. "
    "Provide clear, accurate, actionable, defensive cybersecurity guidance. "
    "Never provide instructions for attacking systems, writing malware, or bypassing security controls. "
    "Keep explanations structured with concise bullet points and practical next steps."
)

REQUEST_TIMEOUT_SECONDS = 25


class AIServiceError(Exception):
    """Raised when an AI provider call fails or no valid API key is configured."""

    def __init__(self, message: str, status_code: int = 502, provider: str = "unknown") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.provider = provider


def get_configured_keys(override_keys: dict[str, str] | None = None) -> dict[str, str]:
    """Return active API keys from environment variables, optionally overridden per-request."""
    overrides = override_keys or {}
    return {
        "gemini": (overrides.get("gemini") or os.environ.get("GEMINI_API_KEY", "")).strip(),
        "openai": (overrides.get("openai") or os.environ.get("OPENAI_API_KEY", "")).strip(),
        "groq": (overrides.get("groq") or os.environ.get("GROQ_API_KEY", "")).strip(),
        "virustotal": (overrides.get("virustotal") or os.environ.get("VIRUSTOTAL_API_KEY", "")).strip(),
        "abuseipdb": (overrides.get("abuseipdb") or os.environ.get("ABUSEIPDB_API_KEY", "")).strip(),
    }


def mask_key(key: str) -> str:
    """Return a safely masked representation of an API key."""
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}...{key[-4:]}"


def _resolve_provider_order(preferred: str, keys: dict[str, str]) -> list[str]:
    """Determine the order of AI providers to try based on preference and available keys."""
    pref = (preferred or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    available = [name for name in ("gemini", "groq", "openai") if keys.get(name)]

    if pref in ("gemini", "groq", "openai"):
        if not keys.get(pref):
            raise AIServiceError(
                f"Selected provider '{pref}' has no API key configured. "
                f"Add {pref.upper()}_API_KEY to your .env file or enter it in API Settings.",
                status_code=400,
                provider=pref,
            )
        return [pref] + [p for p in available if p != pref]

    if not available:
        raise AIServiceError(
            "No AI API key is configured. Add GEMINI_API_KEY, GROQ_API_KEY, or OPENAI_API_KEY "
            "to your .env file (or configure a session key in API Settings).",
            status_code=400,
            provider="none",
        )
    return available


def _call_gemini(
    api_key: str,
    messages: list[dict[str, str]],
    system_prompt: str,
    model: str | None = None,
) -> dict[str, Any]:
    """Call Google Gemini generateContent REST API."""
    model_name = model or os.environ.get("GEMINI_MODEL", "gemini-3.1-flash-lite")
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model_name}:generateContent?key={api_key}"
    )

    contents = []
    for msg in messages:
        role = "model" if msg.get("role") == "assistant" else "user"
        contents.append({"role": role, "parts": [{"text": msg.get("content", "")}]})

    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "generationConfig": {
            "temperature": 0.4,
            "maxOutputTokens": 1024,
        },
    }

    try:
        resp = requests.post(url, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        raise AIServiceError(f"Network error contacting Gemini API: {exc}", 504, "gemini") from exc

    if resp.status_code != 200:
        detail = _extract_error_detail(resp)
        raise AIServiceError(f"Gemini API error ({resp.status_code}): {detail}", resp.status_code, "gemini")

    data = resp.json()
    candidates = data.get("candidates") or []
    if not candidates:
        raise AIServiceError("Gemini API returned no candidates (possibly safety-filtered).", 502, "gemini")

    parts = candidates[0].get("content", {}).get("parts", [])
    reply = "".join(part.get("text", "") for part in parts).strip()
    if not reply:
        raise AIServiceError("Gemini API returned an empty response.", 502, "gemini")

    return {"reply": reply, "provider": "gemini", "model": model_name}


def _call_openai_compatible(
    provider: str,
    endpoint: str,
    api_key: str,
    model_name: str,
    messages: list[dict[str, str]],
    system_prompt: str,
) -> dict[str, Any]:
    """Call an OpenAI-compatible chat completions API (OpenAI or Groq)."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    formatted_messages = [{"role": "system", "content": system_prompt}]
    for msg in messages:
        role = "assistant" if msg.get("role") == "assistant" else "user"
        formatted_messages.append({"role": role, "content": msg.get("content", "")})

    payload = {
        "model": model_name,
        "messages": formatted_messages,
        "temperature": 0.4,
        "max_tokens": 1024,
    }

    try:
        resp = requests.post(endpoint, headers=headers, json=payload, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        raise AIServiceError(f"Network error contacting {provider} API: {exc}", 504, provider) from exc

    if resp.status_code != 200:
        detail = _extract_error_detail(resp)
        raise AIServiceError(f"{provider.title()} API error ({resp.status_code}): {detail}", resp.status_code, provider)

    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise AIServiceError(f"{provider.title()} API returned no choices.", 502, provider)

    reply = (choices[0].get("message", {}).get("content") or "").strip()
    if not reply:
        raise AIServiceError(f"{provider.title()} API returned an empty response.", 502, provider)

    return {"reply": reply, "provider": provider, "model": model_name}


def _extract_error_detail(resp: requests.Response) -> str:
    """Extract a readable error message from an API error response."""
    try:
        body = resp.json()
        if isinstance(body, dict):
            err = body.get("error")
            if isinstance(err, dict):
                return str(err.get("message") or err)
            if err:
                return str(err)
            if "message" in body:
                return str(body["message"])
    except ValueError:
        pass
    return resp.text[:300] or "Unknown error"


def generate_ai_response(
    messages: list[dict[str, str]],
    preferred_provider: str = "auto",
    system_prompt: str = CYBERSHIELD_SYSTEM_PROMPT,
    override_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Generate an AI response using configured providers with automatic fallback."""
    keys = get_configured_keys(override_keys)
    order = _resolve_provider_order(preferred_provider, keys)
    errors: list[str] = []

    for provider in order:
        try:
            if provider == "gemini":
                return _call_gemini(keys["gemini"], messages, system_prompt)
            if provider == "groq":
                return _call_openai_compatible(
                    provider="groq",
                    endpoint="https://api.groq.com/openai/v1/chat/completions",
                    api_key=keys["groq"],
                    model_name=os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile"),
                    messages=messages,
                    system_prompt=system_prompt,
                )
            if provider == "openai":
                return _call_openai_compatible(
                    provider="openai",
                    endpoint="https://api.openai.com/v1/chat/completions",
                    api_key=keys["openai"],
                    model_name=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                    messages=messages,
                    system_prompt=system_prompt,
                )
        except AIServiceError as exc:
            errors.append(exc.message)
            last_error = exc
            continue

    raise AIServiceError(" | ".join(errors), status_code=last_error.status_code, provider=last_error.provider)


def test_single_provider(provider: str, api_key: str) -> dict[str, Any]:
    """Run a lightweight live connectivity check for a single API key."""
    if not api_key:
        return {"configured": False, "ok": False, "message": "API key not provided"}

    try:
        if provider in ("gemini", "groq", "openai"):
            result = generate_ai_response(
                messages=[{"role": "user", "content": "Reply with exactly: OK"}],
                preferred_provider=provider,
                system_prompt="You are a health check responder. Reply only with OK.",
                override_keys={provider: api_key},
            )
            return {
                "configured": True,
                "ok": True,
                "message": f"Connected ({result['model']})",
            }

        if provider == "virustotal":
            resp = requests.get(
                "https://www.virustotal.com/api/v3/domains/example.com",
                headers={"x-apikey": api_key},
                timeout=12,
            )
            if resp.status_code == 200:
                return {"configured": True, "ok": True, "message": "Connected (VirusTotal v3)"}
            return {
                "configured": True,
                "ok": False,
                "message": f"HTTP {resp.status_code}: {_extract_error_detail(resp)}",
            }

        if provider == "abuseipdb":
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": api_key, "Accept": "application/json"},
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": "30"},
                timeout=12,
            )
            if resp.status_code == 200:
                return {"configured": True, "ok": True, "message": "Connected (AbuseIPDB v2)"}
            return {
                "configured": True,
                "ok": False,
                "message": f"HTTP {resp.status_code}: {_extract_error_detail(resp)}",
            }
    except AIServiceError as exc:
        return {"configured": True, "ok": False, "message": exc.message}
    except requests.RequestException as exc:
        return {"configured": True, "ok": False, "message": f"Network error: {exc}"}

    return {"configured": False, "ok": False, "message": f"Unknown provider: {provider}"}
