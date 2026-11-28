"""Startup seeding — env keys into the rotation pool.

The three OpenRouter env keys (+ up to three NVIDIA and three Gemini
keys) map to deployments or-1/or-2/or-3/nvidia[-2/-3]/gemini[-2/-3] (the ``litellm_deployment``
column — kept its name so no migration is needed). For the router
to rotate over them with per-key locks and daily counters, they
need rows in ``provider_keys``. This module creates those rows
idempotently on every gateway start:

  * keyed by deployment (unique): a row already present with the
    same key_last4 is left alone; a rotated env key updates the
    ciphertext + last4 in place.
  * the env key value is encrypted (AES-256-GCM) before storage;
    the plaintext never leaves the process.
  * no registration step exists any more: the router resolves
    store rows at request time, so a seeded row joins the
    rotation immediately (LiteLLM's deployment sync is gone
    with LiteLLM itself, 2026-11-28).

Runs once at supervisor startup. A failure here (Supabase down)
is logged, not fatal: the gateway still serves, the router just
has no keys until Supabase recovers, and the admin can add keys
from the panel.
"""
from __future__ import annotations

import logging
import os

from . import crypto
from .providers import PROVIDERS
from .store import Store

log = logging.getLogger("lite-llm.seed")

# env var -> (provider, deployment, label)
# Multiple keys per provider are supported end to end: the router
# tries every active key for a provider in priority order (fill-first),
# and the dashboard Add Key form accepts any provider + label with no
# one-per-provider check. The env slots below are the deploy-time path
# for extra keys; the dashboard is the runtime path. See
# docs/api-keys-design.md §5 for the honest caveat: extra keys on the
# SAME account do NOT multiply a per-account daily cap (OpenRouter
# 50/day and Gemini ~20/day are per account, not per key).
ENV_KEYS: list[tuple[str, str, str, str]] = [
    ("OPENROUTER_API_KEY_1", "openrouter", "or-1", "Env: OpenRouter 1 (own)"),
    ("OPENROUTER_API_KEY_2", "openrouter", "or-2", "Env: OpenRouter 2 (friend 1)"),
    ("OPENROUTER_API_KEY_3", "openrouter", "or-3", "Env: OpenRouter 3 (friend 2)"),
    ("NVIDIA_API_KEY", "nvidia_nim", "nvidia", "Env: NVIDIA NIM"),
    ("NVIDIA_API_KEY_2", "nvidia_nim", "nvidia-2", "Env: NVIDIA NIM 2"),
    ("NVIDIA_API_KEY_3", "nvidia_nim", "nvidia-3", "Env: NVIDIA NIM 3"),
    ("GEMINI_API_KEY", "gemini", "gemini", "Env: Gemini"),
    ("GEMINI_API_KEY_2", "gemini", "gemini-2", "Env: Gemini 2"),
    ("GEMINI_API_KEY_3", "gemini", "gemini-3", "Env: Gemini 3"),
]

# Priority within a provider (fill-first: lowest number drains first).
# Deployments not listed here default to 1.
_KEY_PRIORITY = {
    "or-1": 1, "or-2": 2, "or-3": 3,
    "nvidia-2": 2, "nvidia-3": 3,
    "gemini-2": 2, "gemini-3": 3,
}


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
        # Dashboard -> Render mirror (server/render_sync.py): a key
        # added in the panel is ALSO written to this env var, so on
        # the redeploy that the env change triggers, this env key
        # already has a dashboard row (different deployment name,
        # same plaintext). Seeding a second row would rotate the
        # SAME key twice (two rows, two locks, two quota counters).
        # Skip: the key is already in rotation; the env var is its
        # backup copy if the Supabase row is ever lost.
        if existing is None and _row_with_same_value(
            store, provider, value, encryption_key
        ):
            log.info(
                "env key %s already in rotation from a dashboard row; "
                "skipping seed (env var is a backup copy)",
                deployment,
            )
            continue
        row = {
            "provider": provider,
            "label": label,
            "encrypted_key": crypto.encrypt_key(value, encryption_key),
            "key_last4": crypto.key_last4(value),
            "priority": _KEY_PRIORITY.get(deployment, 1),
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


def _row_with_same_value(
    store: Store, provider: str, value: str, encryption_key: bytes
) -> bool:
    """True when a row for this provider already holds this EXACT
    plaintext key (decrypt-compare, not last4 — two different keys
    can share a last4). Rows that cannot be decrypted are treated
    as different, so a corrupt row never blocks a seed."""
    for row in store.list_keys(provider=provider, active_only=False):
        try:
            if crypto.decrypt_key(row["encrypted_key"], encryption_key) == value:
                return True
        except Exception:  # noqa: BLE001 — undecryptable row != this key
            continue
    return False

