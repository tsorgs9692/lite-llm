"""Provider registry — upstream providers, as DATA.

Each entry describes one upstream: where it lives, how it
authenticates, how a key is validated live, which model it serves
by default, and what its free quota looks like. Adding a provider
means adding one entry here (and one row in the Supabase
``providers`` table, seeded by migration 002) — no router change.

The registry is deliberately OpenAI-compatible-first: the gateway
calls each provider's ``/chat/completions`` directly (see
``server/upstream.py``), so the registry records the chat base URL
and auth style per provider. Non-OpenAI providers are reached
through their OpenAI-compatible endpoint — Gemini's is
``.../v1beta/openai/`` (Bearer key), NOT its native ``/v1beta``
root; the native root is only used for live key validation.

Validation endpoints (research report §3/§6.5):
  * OpenRouter: GET https://openrouter.ai/api/v1/key — returns
    the key's credit usage/limit (USD) AND the free-model daily
    request counter (``free_model_daily_requests`` {used, limit,
    remaining}). Only the latter is a request cap: ``data.limit``
    is a dollar spending cap (onboarding keys ship with $100),
    never a daily request limit — reading it as one stored 100
    for a key whose real ceiling is 50 (fixed 2026-11-28).
    Source: https://openrouter.ai/docs/api_reference/limits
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
# models_url / models_kind: the provider's models-list endpoint,
# used by server/discovery.py to find the free models a key can
# use (auto-discovery on Add Key / Verify / Test). kinds:
#   "openai_free_suffix" — OpenAI {"data": [{"id"}]} shape, keep
#     only ids ending in ":free" (OpenRouter's free tier marker).
#   "openai_all" — same shape, keep every id (NVIDIA / xAI /
#     custom: everything listed is usable on that key).
#   "gemini" — {"models": [{"name": "models/x",
#     "supportedGenerationMethods": [...]}]}; keep generateContent
#     models, strip the "models/" prefix.
# models_auth: "bearer" (Authorization header) or "query_key"
# (Gemini's native endpoint takes ?key=).
# Stable Gemini chat models whose standard requests have a documented
# free tier. The models endpoint also returns paid, preview, image and
# audio models; it is not a free-tier catalog.
GEMINI_MODEL_RPM_LIMITS = {
    # Conservative starting guardrails based on the lower end of the
    # published/observed ranges; each Google project can have different limits.
    "gemini-3.8-flash": 10,
    "gemini-3.5-flash": 10,
    "gemini-2.5-flash": 10,
    "gemini-3.5-flash-lite": 15,
    "gemini-3.1-flash-lite": 15,
    "gemini-2.5-flash-lite": 15,
}

GEMINI_FREE_CHAT_MODELS = frozenset({
    "gemini-3.8-flash",
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    # Legacy free models remain usable on projects where Google still exposes them.
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
})

PROVIDERS: dict[str, dict] = {
    "openrouter": {
        "display_name": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "auth_header": "bearer",
        "validate_url": "https://openrouter.ai/api/v1/key",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "nvidia/nemotron-3-ultra-550b-a55b:free",
        "daily_limit": 50,
        "reset_clock": "utc-midnight",
        "category": "freeTier",
        "models_url": "https://openrouter.ai/api/v1/models",
        "models_kind": "openai_free_suffix",
        "models_auth": "bearer",
    },
    "nvidia_nim": {
        "display_name": "NVIDIA NIM",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "auth_header": "bearer",
        "validate_url": "https://integrate.api.nvidia.com/v1/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        # Current NVIDIA API Catalog free chat endpoint. The old
        # meta/llama-3.2-90b-vision-instruct default is no longer a
        # reliable first-run model for newly issued catalog keys.
        "default_model": "nvidia/nemotron-3.5-lightning-30b-a3b",
        "daily_limit": None,  # 40 req/min, no published daily cap
        "reset_clock": None,
        "category": "freeTier",
        "models_url": "https://integrate.api.nvidia.com/v1/models",
        "models_kind": "openai_all",
        "models_auth": "bearer",
    },
    "gemini": {
        "display_name": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        # Chat completions go through Gemini's OpenAI-compatible
        # endpoint, which takes a Bearer key (the native /v1beta
        # root above is only for key validation with x-goog-api-key).
        "chat_base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "auth_header": "x-goog-api-key",
        "validate_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "gemini-3.8-flash",
        "daily_limit": None,  # Google enforces dynamic per-project/model quotas
        "reset_clock": None,
        "category": "freeTier",
        "models_url": "https://generativelanguage.googleapis.com/v1beta/models",
        "models_kind": "gemini",
        "models_auth": "query_key",
    },
    "xai": {
        "display_name": "Grok (xAI)",
        "base_url": "https://api.x.ai/v1",
        "auth_header": "bearer",
        "validate_url": "https://api.x.ai/v1/models",
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": "grok-4.3",
        "daily_limit": None,  # PAID ONLY — no free tier at all
        "reset_clock": None,
        "category": "paid",
        "models_url": "https://api.x.ai/v1/models",
        "models_kind": "openai_all",
        "models_auth": "bearer",
    },
    "custom": {
        "display_name": "Custom provider",
        "base_url": None,  # per-key, from the admin form
        "auth_header": "bearer",
        "validate_url": None,  # {base_url}/models
        "validate_method": "GET",
        "timeout_ms": 15_000,
        "default_model": None,  # per-key, from the admin form
        "daily_limit": None,
        "reset_clock": None,
        "category": "custom",
        "models_url": None,  # {base_url}/models, per key
        "models_kind": "openai_all",
        "models_auth": "bearer",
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
    if provider == "nvidia_nim" and timeout == 15:
        # NVIDIA hosted endpoints can cold-start more slowly than model listing.
        timeout = 30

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
        if provider == "nvidia_nim" and exc.code in (403, 404, 405, 501):
            return _validate_nvidia_chat_key(key, timeout=timeout)
        if exc.code in (401, 403):
            return ValidationResult(False, f"provider rejected the key (HTTP {exc.code})")
        if exc.code == 402:
            return ValidationResult(
                False, "provider reports no prepaid balance (HTTP 402)"
            )
        return ValidationResult(False, f"provider returned HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError) as exc:
        if provider == "nvidia_nim":
            return _validate_nvidia_chat_key(key, timeout=timeout)
        return ValidationResult(False, f"could not reach provider: {exc}")

    daily_limit = entry.get("daily_limit")
    if provider == "openrouter":
        # GET /api/v1/key returns {"data": {...}} with THREE
        # different numbers — do not confuse them:
        #   * data.limit — the key's CREDIT limit in USD, a
        #     spending cap on paid models (onboarding keys ship
        #     with $100). It is NOT a request cap.
        #   * data.rate_limit.requests — the burst rate limit per
        #     interval (e.g. 20 per 10s). Also not the daily cap.
        #   * data.free_model_daily_requests.limit — the daily
        #     free-model request ceiling (50/day, or 1,000/day
        #     once the account has bought >= $10 of credits in
        #     its lifetime). THIS is the daily_limit.
        # Absent/invalid -> fall back to the entry default (50).
        # Source: https://openrouter.ai/docs/api_reference/limits
        try:
            data = json.loads(payload).get("data") or {}
            counter = data.get("free_model_daily_requests") or {}
            if isinstance(counter.get("limit"), (int, float)):
                daily_limit = int(counter["limit"])
        except (json.JSONDecodeError, AttributeError):
            pass
    return ValidationResult(True, "key is valid", daily_limit=daily_limit)


def _validate_nvidia_chat_key(key: str, *, timeout: int) -> ValidationResult:
    """Validate NVIDIA API Catalog credentials on its documented chat API.

    NVIDIA's quickstart uses Bearer auth and
    ``POST /v1/chat/completions``. A real, small response also proves the
    account can invoke the selected free chat endpoint, unlike a models-list
    request which says nothing about inference access.
    """
    url = "https://integrate.api.nvidia.com/v1/chat/completions"
    body = json.dumps({
        "model": PROVIDERS["nvidia_nim"]["default_model"],
        "messages": [{"role": "user", "content": "Reply with OK."}],
        "max_tokens": 128,
        "stream": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            return ValidationResult(False, "NVIDIA rejected the API key (HTTP 401)")
        if exc.code == 403:
            return ValidationResult(
                False,
                "NVIDIA denied chat access (HTTP 403); check Developer Program membership and model endpoint access",
            )
        if exc.code == 402:
            return ValidationResult(False, "NVIDIA reports insufficient API credits (HTTP 402)")
        if exc.code == 429:
            return ValidationResult(False, "NVIDIA rate-limited key validation (HTTP 429); retry after its cooldown")
        return ValidationResult(False, f"NVIDIA chat validation returned HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError):
        return ValidationResult(False, "could not reach NVIDIA chat endpoint")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return ValidationResult(False, "NVIDIA returned an unreadable chat response")

    choices = payload.get("choices") if isinstance(payload, dict) else None
    first = choices[0] if isinstance(choices, list) and choices else None
    message = first.get("message") if isinstance(first, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str) and content.strip():
        return ValidationResult(True, "NVIDIA key and free chat endpoint are working")
    return ValidationResult(False, "NVIDIA accepted the key but the free chat endpoint returned no text")



def resolve_chat_endpoint(
    provider: str, model: str, meta: dict | None = None
) -> tuple[str, str, str]:
    """Where a chat-completion call for one provider key goes.

    Returns (base_url, bare_model, auth_header). The stored ``model``
    is already the bare upstream model id (e.g. OpenRouter
    ``nvidia/nemotron-3-ultra-550b-a55b:free``); it is returned
    unchanged except that a provider prefix is stripped if one was
    stored by mistake. Raises ValueError for an unknown provider or
    a custom provider with no/invalid base URL.

    Auth: every provider's chat endpoint takes a Bearer key except
    Gemini's native API — but chat goes through Gemini's
    OpenAI-compatible endpoint, which also takes Bearer, so the
    registry's ``x-goog-api-key`` is overridden here.
    """
    meta = meta or {}
    if provider == "custom":
        base_url = str(meta.get("base_url") or "")
        if not base_url.startswith("https://"):
            raise ValueError(
                "custom provider needs an https:// base_url (set it in the admin panel)"
            )
        return base_url.rstrip("/"), model, "bearer"
    entry = PROVIDERS.get(provider)
    if entry is None:
        raise ValueError(f"unknown provider: {provider}")
    base_url = str(entry.get("chat_base_url") or entry.get("base_url") or "")
    if not base_url:
        raise ValueError(f"provider {provider} has no chat base URL")
    auth_header = "bearer" if provider == "gemini" else str(entry.get("auth_header") or "bearer")
    return base_url.rstrip("/"), model, auth_header
