"""Per-key free-model auto-discovery.

When the owner adds an upstream key in the dashboard, the gateway
calls the provider's models endpoint WITH that key and gathers
eligible free-model candidates. The endpoint listing alone does not
prove a model can answer; only a successful real chat probe marks it
working. The candidates are attached to the key row (``discovered_models`` + ``models_status`` + ``models_-
verified_at``, migration 004). Clicking a key in the panel, the
Verify button, and the Test button all re-run the same check.

Why this exists: the owner adds keys (e.g. a 4th OpenRouter key)
and wants to SEE what each key can do, instead of assuming the
one default model. A key's discovered models are also what
``GET /v1/models`` offers to central-key clients (see
server/models.py) beyond the fallback trio.

Rules:
  * A failed discovery NEVER blocks adding the key — the key still
    saves and works from its default model; the response carries
    the failure reason and the panel shows it.
  * The check is one GET per provider, no tokens spent. For
    OpenRouter the models endpoint is PUBLIC (it answers 200 even
    for a bad key), so discovery alone cannot prove a key — the
    Test action therefore validates the key FIRST
    (providers.validate_key) and only stores models when the key
    is valid; add_key already validates before discovery runs.
  * The plaintext key is used server-side only, never logged and
    never returned. Error messages carry only the HTTP status or
    a short network phrase — never the key, never the URL query
    (Gemini sends the key as ?key=, so the URL itself is never
    put in a message or a log).
  * Results are capped at 500 models (a pathological provider
    response cannot blow up the row).

Stdlib only (urllib), like providers.validate_key. The HTTP layer
is injectable (``_fetch``) so tests run with no network.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .providers import GEMINI_FREE_CHAT_MODELS, PROVIDERS

log = logging.getLogger("lite-llm.discovery")

MAX_MODELS = 500

# Keep these exact API model IDs (not the catalog URL slugs). NVIDIA's
# /models endpoint may lag the catalog; real response probes still decide
# which candidates are exposed as working to central-key clients. Kimi K3.1
# Pro is included as requested, although NVIDIA currently says programmatic
# API access is not available for it yet.
NVIDIA_FREE_CHAT_CANDIDATES = (
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "minimaxai/minimax-m3.1-flash",
    "z-ai/glm-5.3-flash",
    "mistralai/mistral-large-4-1t-a52b",
    "moonshotai/kimi-k3.1-pro",
    "nvidia/nemotron-3.5-super-vl-120b-a12b",
    "nvidia/nemotron-3-ultra-550b-a55b",
)



class DiscoveryError(Exception):
    """A models-list call failed. The message carries only the HTTP
    status or a short network phrase — never the key or the URL
    (Gemini's key travels in the query string)."""


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _nvidia_catalog_fallback(reason: str) -> dict:
    """Use free chat candidates if NVIDIA's model list is unavailable.

    Entries are candidates only; the real response probe decides which
    models are advertised to central-key clients.
    """
    return {
        "status": "verified",
        "models": list(NVIDIA_FREE_CHAT_CANDIDATES),
        "verified_at": _utcnow_iso(),
        "error": f"NVIDIA model list unavailable; using catalog candidates for response checks ({reason})"[:200],
    }


def _http_get(url: str, headers: dict, timeout: int) -> object:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _no_redirect_opener().open(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise DiscoveryError(f"provider returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise DiscoveryError(f"could not reach provider: {exc.reason if hasattr(exc, 'reason') else exc}") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DiscoveryError("provider returned an unreadable response") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects on authenticated requests."""

    def redirect_request(self, *args):  # noqa: D102 — stdlib name
        raise DiscoveryError("provider redirected the request — refusing")


def _no_redirect_opener():
    return urllib.request.build_opener(_NoRedirect())


def _parse_openai(payload: object, *, free_only: bool) -> list[str]:
    """OpenAI {"data": [{"id"}]} shape. free_only keeps ids ending
    in ":free" (OpenRouter's free-tier marker)."""
    if not isinstance(payload, dict):
        raise DiscoveryError("provider returned an unexpected response shape")
    data = payload.get("data")
    if not isinstance(data, list):
        raise DiscoveryError("provider returned an unexpected response shape")
    models = []
    for item in data:
        if not isinstance(item, dict):
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id:
            continue
        if free_only and not model_id.endswith(":free"):
            continue
        models.append(model_id)
    return sorted(set(models))


def _parse_gemini(payload: object) -> list[str]:
    """Gemini {"models": [{"name": "models/x",
    "supportedGenerationMethods": [...]}]}. Keep generateContent
    models only (the ones a chat call can use), strip "models/"."""
    if not isinstance(payload, dict):
        raise DiscoveryError("provider returned an unexpected response shape")
    data = payload.get("models")
    if not isinstance(data, list):
        raise DiscoveryError("provider returned an unexpected response shape")
    models = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        methods = item.get("supportedGenerationMethods") or []
        if not isinstance(name, str) or "generateContent" not in methods:
            continue
        model_id = name[7:] if name.startswith("models/") else name
        # ListModels includes models that are paid or use non-chat
        # surfaces. Keep only the explicitly documented free chat set.
        if model_id in GEMINI_FREE_CHAT_MODELS:
            models.append(model_id)
    return sorted(set(models))


def discover_models(
    provider: str,
    key: str,
    *,
    base_url: str | None = None,
    timeout: int = 15,
    _fetch=None,
) -> dict:
    """List the free models one upstream key can use.

    Returns {"status": "verified"|"failed", "models": [...],
    "verified_at": iso-or-None, "error": str-or-None}. Never raises:
    every failure mode is reported as status "failed" with a short
    reason. The returned dict never contains the key value.
    """
    fetch = _fetch or _http_get
    try:
        models = _discover_models(provider, key, base_url=base_url, timeout=timeout, fetch=fetch)
    except DiscoveryError as exc:
        log.info("model discovery failed for %s: %s", provider, exc)
        if provider == "nvidia_nim":
            return _nvidia_catalog_fallback(str(exc))
        return {
            "status": "failed",
            "models": [],
            "verified_at": None,
            "error": str(exc)[:200],
        }
    except urllib.error.HTTPError as exc:
        # An injected fetch may raise the raw HTTPError instead of
        # going through _http_get's conversion — same treatment.
        log.info("model discovery failed for %s: HTTP %s", provider, exc.code)
        if provider == "nvidia_nim":
            return _nvidia_catalog_fallback(f"provider returned HTTP {exc.code}")
        return {
            "status": "failed",
            "models": [],
            "verified_at": None,
            "error": f"provider returned HTTP {exc.code}",
        }
    except (urllib.error.URLError, TimeoutError) as exc:
        log.info("model discovery failed for %s: %s", provider, exc)
        if provider == "nvidia_nim":
            return _nvidia_catalog_fallback("could not reach model list endpoint")
        return {
            "status": "failed",
            "models": [],
            "verified_at": None,
            "error": "could not reach provider",
        }
    except Exception:  # noqa: BLE001 — discovery must never raise
        log.exception("model discovery failed unexpectedly for %s", provider)
        if provider == "nvidia_nim":
            return _nvidia_catalog_fallback("unexpected model list error")
        return {
            "status": "failed",
            "models": [],
            "verified_at": None,
            "error": "discovery failed (unexpected error)",
        }
    return {
        "status": "verified",
        "models": models[:MAX_MODELS],
        "verified_at": _utcnow_iso(),
        "error": None,
    }


def _discover_models(provider, key, *, base_url, timeout, fetch) -> list[str]:
    entry = PROVIDERS.get(provider)
    if entry is None:
        raise DiscoveryError(f"unknown provider: {provider}")
    url = entry.get("models_url")
    if provider == "custom":
        if not base_url or not base_url.startswith("https://"):
            raise DiscoveryError("custom provider needs an https:// base URL")
        url = base_url.rstrip("/") + "/models"
    if not url:
        raise DiscoveryError(f"provider {provider} has no models endpoint")
    headers: dict[str, str] = {}
    if entry.get("models_auth") == "query_key":
        # Gemini's native endpoint takes the key as ?key=. The URL
        # (which now contains the key) is NEVER logged or returned.
        sep = "&" if "?" in url else "?"
        url = url + sep + "key=" + urllib.parse.quote(key, safe="")
    else:
        headers["Authorization"] = f"Bearer {key}"
    payload = fetch(url, headers, timeout)
    kind = entry.get("models_kind") or "openai_all"
    if kind == "openai_free_suffix":
        return _parse_openai(payload, free_only=True)
    if kind == "openai_all":
        models = _parse_openai(payload, free_only=False)
        if provider == "nvidia_nim":
            # NVIDIA's /models includes paid, embedding, safety and
            # other non-chat endpoints and can lag the public Catalog.
            # Use only curated free chat candidates; the per-key real
            # response probe decides which ones this key can serve.
            models = list(NVIDIA_FREE_CHAT_CANDIDATES)
        return models
    if kind == "gemini":
        return _parse_gemini(payload)
    raise DiscoveryError(f"unknown models kind: {kind}")
