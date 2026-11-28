"""Provider registry — upstream providers, as DATA.

Each entry describes one upstream: where it lives, how it
authenticates, how a key is validated live, which model it serves
by default, and what its free quota looks like. Adding a provider
means adding one entry here (and one row in the Supabase
``providers`` table, seeded by migration 002) — no router change.

The registry is deliberately OpenAI-compatible-first: LiteLLM owns
execution/translation, so the gateway only needs the metadata that
drives key validation, quota display and reset clocks. Non-OpenAI
providers (Gemini's native format) are reached through LiteLLM's
own adapters; the registry only records how to *validate* their key.

Validation endpoints (research report §3/§6.5):
  * OpenRouter: GET https://openrouter.ai/api/v1/key — returns the
    key's own usage/limit counters.
  * NVIDIA NIM: GET https://integrate.api.nvidia.com/v1/models
  * Gemini: GET https://generativelanguage.googleapis.com/v1beta/models
    (key in the x-goog-api-key header)
  * xAI: GET https://api.x.ai/v1/models — also reveals whether the
    account has prepaid credits (a $0 key is rejected).
  * Custom: GET {base_url}/models — the provider must be
    OpenAI-compatible.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

# -- Registry -------------------------------------------------------------
# daily_limit: free requests/day, None = no published daily cap.
# reset_clock: 'utc-midnight' | 'pacific-midnight' | None.
# default_model: the model a key of this provider serves when the
# admin adds a key without naming a model.
PROVIDERS: dict[str, dict] = {
    "openrouter": {
        "display_name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "auth_header": "bearer",
        "validate_url": "https://openrouter.ai/api/v1/key",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "nvidia/nemotron-3-ultra-550b-a55b:free",
        "litellm_prefix": "openrouter/",
        "daily_limit": 50,
        "reset_clock": "utc-midnight",
        "category": "freeTier",
    },
    "nvidia_nim": {
        "display_name": "NVIDIA NIM",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "auth_header": "bearer",
        "validate_url": "https://integrate.api.nvidia.com/v1/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "meta/llama-3.2-90b-vision-instruct",
        "litellm_prefix": "nvidia_nim/",
        "daily_limit": None,  # 40 req/min, no published daily cap
        "reset_clock": None,
        "category": "freeTier",
    },
    "gemini": {
        "display_name": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "auth_header": "x-goog-api-key",
        "validate_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "gemini-2.5-flash",
        "litellm_prefix": "gemini/",
        "daily_limit": 20,  # verify live in AI Studio; repeatedly cut
        "reset_clock": "pacific-midnight",
        "category": "freeTier",
    },
    "xai": {
        "display_name": "Grok (xAI)",
        "base_url": "https://api.x.ai/v1",
        "auth_header": "bearer",
        "validate_url": "https://api.x.ai/v1/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "grok-4.3",
        "litellm_prefix": "xai/",
        "daily_limit": None,  # PAID ONLY — no free tier at all
        "reset_clock": None,
        "category": "paid",
    },
    "custom": {
        "display_name": "Custom provider",
        "base_url": None,  # per-key, from the admin form
        "auth_header": "bearer",
        "validate_url": None,  # {base_url}/models
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": None,  # per-key, from the admin form
        "litellm_prefix": "openai/",
        "daily_limit": None,
        "reset_clock": None,
        "category": "custom",
    },
}


class ValidationResult:
    """Outcome of a live key validation."""

    def __init__(self, ok: bool, message: str, daily_limit: int | None = None) -> None:
        self.ok = ok
        self.message = message
        self.daily_limit = daily_limit


def validate_key(
    provider: str,
    key: str,
    *,
    base_url: str | None = None,
    timeout: int = 15,
) -> ValidationResult:
    """Validate an upstream key live against its provider.

    Returns ok=True only on an HTTP 200 from the provider's
    validation endpoint. 401/403 means the key is wrong; a network
    error or 5xx means 'could not verify' — the caller must reject
    the key in both cases (never store an unvalidated key).
    """
    entry = PROVIDERS.get(provider)
    if entry is None:
        return ValidationResult(False, f"unknown provider: {provider}")

    url = entry["validate_url"]
    if provider == "custom":
        if not base_url:
            return ValidationResult(False, "custom provider needs a base URL")
        url = base_url.rstrip("/") + "/models"

    headers: dict[str, str] = {}
    if entry["auth_header"] == "bearer":
        headers["Authorization"] = f"Bearer {key}"
    elif entry["auth_header"] == "x-goog-api-key":
        headers["x-goog-api-key"] = key

    req = urllib.request.Request(url, headers=headers, method=entry["validate_method"])
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return ValidationResult(False, f"provider rejected the key (HTTP {exc.code})")
        if exc.code == 402:
            return ValidationResult(
                False, "provider reports no prepaid balance (HTTP 402)"
            )
        return ValidationResult(False, f"provider returned HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError) as exc:
        return ValidationResult(False, f"could not reach provider: {exc}")

    daily_limit = entry.get("daily_limit")
    if provider == "openrouter":
        # GET /api/v1/key returns {"data": {"limit": ..., "usage": ...}}.
        try:
            data = json.loads(payload).get("data") or {}
            if isinstance(data.get("limit"), (int, float)):
                daily_limit = int(data["limit"])
        except (json.JSONDecodeError, AttributeError):
            pass
    return ValidationResult(True, "key is valid", daily_limit=daily_limit)


def litellm_model(provider: str, model: str) -> str:
    """LiteLLM model string for a (provider, upstream model) pair,
    e.g. ('openrouter', 'x/y:free') -> 'openrouter/x/y:free'."""
    entry = PROVIDERS[provider]
    prefix = entry["litellm_prefix"]
    if model.startswith(prefix):
        return model
    return prefix + model
