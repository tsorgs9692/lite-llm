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
     step is a one-step pick on one provider.
  2. every other requestable model, grouped by provider in the
     same provider order as the chain, then alphabetically:
     each active key's own ``provider/model`` plus its verified
     discovered free models (discovery: server/discovery.py).
     A model listed under several keys appears once.
  3. any other combo names, sorted.

A key whose models were never verified contributes only its own
default model; a key with status "failed" contributes nothing
beyond it. Disabled keys contribute nothing.
"""
from __future__ import annotations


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

    # 1. The chain, then its steps in fallback order.
    if default:
        add(default["name"])
        for step in steps:
            add(str(step))

    # 2. Per-key models + verified discovered extras, grouped by
    # provider in chain order (then alphabetical), keys by priority.
    provider_order = [str(s).partition("/")[0] for s in steps]
    keys = store.list_keys(active_only=True)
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
        if provider and model:
            add(f"{provider}/{model}")
        if (key.get("models_status") or "") == "verified":
            for discovered in key.get("discovered_models") or []:
                if isinstance(discovered, str) and discovered:
                    add(f"{provider}/{discovered}")

    # 3. Any other combos, sorted.
    for name in sorted(combos):
        if name != "chat":
            add(name)
    return models
