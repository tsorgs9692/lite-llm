"""Startup seeding — env keys into the rotation pool.

The three OpenRouter env keys (+ NVIDIA + Gemini) are configured
in litellm_config.yaml as deployments or-1/or-2/or-3/nvidia/gemini.
For the router to rotate over them with per-key locks and daily
counters, they need rows in ``provider_keys``. This module creates
those rows idempotently on every gateway start:

  * keyed by ``litellm_deployment`` (unique): a row already present
    with the same key_last4 is left alone; a rotated env key
    updates the ciphertext + last4 in place.
  * the env key value is encrypted (AES-256-GCM) before storage;
    the plaintext never leaves the process.
  * after seeding, ``sync_deployments()`` makes sure every active
    row's deployment exists in LiteLLM (re-registering any that
    were created while LiteLLM was unreachable).

Runs once at supervisor startup. A failure here (Supabase down)
is logged, not fatal: the gateway still serves, the router just
has no keys until Supabase recovers, and the admin can add keys
from the panel.
"""
from __future__ import annotations

import logging
import os

from . import crypto
from .litellm_client import LiteLLMClient
from .providers import PROVIDERS, litellm_model
from .store import Store

log = logging.getLogger("lite-llm.seed")

# env var -> (provider, deployment, label)
ENV_KEYS: list[tuple[str, str, str, str]] = [
    ("OPENROUTER_API_KEY_1", "openrouter", "or-1", "Env: OpenRouter 1 (own)"),
    ("OPENROUTER_API_KEY_2", "openrouter", "or-2", "Env: OpenRouter 2 (friend 1)"),
    ("OPENROUTER_API_KEY_3", "openrouter", "or-3", "Env: OpenRouter 3 (friend 2)"),
    ("NVIDIA_API_KEY", "nvidia_nim", "nvidia", "Env: NVIDIA NIM"),
    ("GEMINI_API_KEY", "gemini", "gemini", "Env: Gemini"),
]


def seed_env_keys(store: Store, encryption_key: bytes) -> int:
    """Upsert provider_keys rows for every env key that is set.
    Returns the number of rows created or updated."""
    changed = 0
    for env_name, provider, deployment, label in ENV_KEYS:
        value = os.environ.get(env_name)
        if not value or not value.strip():
            continue
        value = value.strip()
        entry = PROVIDERS[provider]
        existing = store.find_key_by_deployment(deployment)
        if existing is not None and existing.get("key_last4") == crypto.key_last4(value):
            continue
        row = {
            "provider": provider,
            "label": label,
            "encrypted_key": crypto.encrypt_key(value, encryption_key),
            "key_last4": crypto.key_last4(value),
            "priority": {"or-1": 1, "or-2": 2, "or-3": 3}.get(deployment, 1),
            "is_active": True,
            "status": "active",
            "daily_limit": entry.get("daily_limit"),
            "model": entry["default_model"],
            "litellm_deployment": deployment,
            "meta": {"source": "env", "env_var": env_name},
        }
        if existing is not None:
            store.update_key(str(existing["id"]), row)
        else:
            store.insert_key(row)
        changed += 1
        log.info("seeded env key %s (provider %s)", deployment, provider)
    return changed


def sync_deployments(store: Store, litellm: LiteLLMClient, encryption_key: bytes) -> int:
    """Ensure every active key row has a LiteLLM deployment.

    Compares the store's deployments against LiteLLM's /v1/models
    and registers any missing ones (decrypting the key in memory,
    localhost only). Returns the number registered.
    """
    try:
        known = {m.get("id") for m in litellm.list_models()}
    except Exception:  # noqa: BLE001 — LiteLLM down: sync later
        log.warning("deployment sync skipped: LiteLLM unreachable")
        return 0
    registered = 0
    for key in store.list_keys(active_only=True):
        deployment = key.get("litellm_deployment")
        if not deployment or deployment in known:
            continue
        try:
            plaintext = crypto.decrypt_key(key["encrypted_key"], encryption_key)
        except crypto.DecryptError:
            log.error("cannot decrypt stored key %s; skipping deployment sync", deployment)
            continue
        meta = key.get("meta") or {}
        ok = litellm.create_deployment(
            deployment,
            model=litellm_model(key["provider"], str(key.get("model") or "")),
            api_key=plaintext,
            api_base=meta.get("base_url") if isinstance(meta, dict) else None,
        )
        if ok:
            registered += 1
            log.info("registered missing LiteLLM deployment %s", deployment)
    return registered
