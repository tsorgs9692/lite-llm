"""What a central key exposes: the GET /v1/models list.

Shared by the gateway (GET /v1/models, central-key auth) and the
admin panel (GET /api/admin/central-key-models, admin auth) so a
client and the panel see the same list.

History — 2026-11-28: the old list returned each key's
``litellm_deployment`` id (``or-1``, ``nvidia``, ``gemini``) plus
combo names. Deployment ids were NEVER requestable: the router
only resolves combo names and "provider/model" strings, so
asking for ``or-1`` answered 404 "unknown model or combo". The
list now contains only ids a client can actually send:

  1. the default combo ``chat`` first, then its steps in fallback
     order — OpenRouter free Nemotron, then NVIDIA free Llama,
     then Gemini free Flash. ``chat`` runs the whole chain; each
     step is a one-step pick on one provider. A step is listed
     only when its provider has an active key installed, and
     ``chat`` itself only when at least one step can serve —
     otherwise a client would pick a model that always 503s
     ("all fallbacks exhausted"). The same rule applies to any
     other combo name.
  2. every other requestable model, grouped by provider in the
     same provider order as the chain, then alphabetically:
     each active key's own ``provider/model`` plus its verified
     discovered free models (discovery: server/discovery.py).
     A model listed under several keys appears once.
  3. any other combo names, sorted.

For Gemini and OpenRouter, a default model is requestable only
after a successful response probe; discovered models also require
a successful probe. Disabled keys contribute nothing.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .providers import GEMINI_FREE_CHAT_MODELS
from .discovery import NVIDIA_FREE_CHAT_CANDIDATES

_PROBE_MAX_AGE_SECONDS = 24 * 60 * 60


def _probe_is_current(probe: dict) -> bool:
    """Only advertise models with a recent real response. Older probe
    records become unavailable until the next bounded health check."""
    if not isinstance(probe, dict) or probe.get("status") != "working":
        return False
    checked_at = probe.get("checked_at")
    if not checked_at:
        # Preserve older successful records written before timestamps
        # were persisted; all new checks include checked_at.
        return True
    try:
        checked = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00"))
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - checked).total_seconds()
        return 0 <= age <= _PROBE_MAX_AGE_SECONDS
    except (TypeError, ValueError):
        return False


def build_models_list(store) -> list[dict]:
    """The /v1/models payload for one store. ``store`` needs
    list_keys(active_only=True) and list_combos() (SupabaseStore
    or MemoryStore)."""
    models: list[dict] = []
    seen: set[str] = set()

    def add(model_id: str) -> None:
        if model_id and model_id not in seen:
            models.append({"id": model_id, "object": "model", "owned_by": "lite-llm"})
            seen.add(model_id)

    combos = {c.get("name"): c for c in store.list_combos() if c.get("name")}
    default = combos.get("chat")
    steps = list((default or {}).get("steps") or [])

    # Installed providers: only these can serve a request. A combo
    # step for a provider with no active key is never requestable —
    # listing it lets a client pick a model that always 503s.
    keys = store.list_keys(active_only=True)

    def step_usable(step: str) -> bool:
        provider, _, model = str(step).partition("/")
        if provider == "gemini" and model not in GEMINI_FREE_CHAT_MODELS:
            return False
        if provider == "openrouter" and not model.endswith(":free"):
            return False
        def working(k):
            probe = ((k.get("meta") or {}).get("model_probes") or {}).get(model, {})
            return _probe_is_current(probe)
        def nvidia_candidate_listed(k):
            return (
                provider == "nvidia_nim"
                and model in NVIDIA_FREE_CHAT_CANDIDATES
                and (k.get("models_status") or "") == "verified"
                and model in (k.get("discovered_models") or [])
            )
        return any(k.get("provider") == provider and (
            (k.get("model") == model and
             (provider not in ("gemini", "openrouter", "nvidia_nim")
              or working(k) or nvidia_candidate_listed(k))) or
            ((k.get("models_status") or "") == "verified" and
             model in (k.get("discovered_models") or []) and
             (working(k) or nvidia_candidate_listed(k)))
        ) for k in keys)

    # 1. The chain, then its usable steps in fallback order.
    if default and any(step_usable(s) for s in steps):
        add(default["name"])
        for step in steps:
            if step_usable(step):
                add(str(step))

    # 2. Per-key models + verified discovered extras, grouped by
    # provider in chain order (then alphabetical), keys by priority.
    provider_order = [str(s).partition("/")[0] for s in steps]
    extras = sorted({str(k.get("provider") or "") for k in keys} - set(provider_order))
    provider_order = provider_order + extras
    keys.sort(
        key=lambda k: (
            provider_order.index(str(k.get("provider") or "")),
            k.get("priority", 999),
        )
    )
    for key in keys:
        provider = str(key.get("provider") or "")
        model = key.get("model")
        default_probe = ((key.get("meta") or {}).get("model_probes") or {}).get(model, {})
        nvidia_default_candidate_listed = (
            provider == "nvidia_nim" and
            model in NVIDIA_FREE_CHAT_CANDIDATES and
            (key.get("models_status") or "") == "verified" and
            model in (key.get("discovered_models") or [])
        )
        default_probe_works = (
            provider not in ("openrouter", "nvidia_nim", "gemini") or
            _probe_is_current(default_probe) or
            nvidia_default_candidate_listed
        )
        openrouter_default_free = (
            provider != "openrouter" or
            (isinstance(model, str) and model.endswith(":free"))
        )
        gemini_default_free = (
            provider != "gemini" or model in GEMINI_FREE_CHAT_MODELS
        )
        if (provider and model and default_probe_works and openrouter_default_free
                and gemini_default_free):
            add(f"{provider}/{model}")
        if (key.get("models_status") or "") == "verified":
            probes = (key.get("meta") or {}).get("model_probes") or {}
            for discovered in key.get("discovered_models") or []:
                if (isinstance(discovered, str) and discovered and
                        (provider != "gemini" or discovered in GEMINI_FREE_CHAT_MODELS) and
                        (provider != "openrouter" or discovered.endswith(":free")) and
                        (_probe_is_current(probes.get(discovered) or {}) or
                         (provider == "nvidia_nim" and
                          discovered in NVIDIA_FREE_CHAT_CANDIDATES))):
                    add(f"{provider}/{discovered}")

    # 3. Any other combo, sorted — only when at least one of its
    # steps has an installed provider.
    for name in sorted(combos):
        if name == "chat":
            continue
        other_steps = list((combos[name] or {}).get("steps") or [])
        if any(step_usable(s) for s in other_steps):
            add(name)
    return models
