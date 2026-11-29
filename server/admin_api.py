"""Thin admin backend — the /api/admin/* endpoints.

The admin panel (admin/app.js) calls these. This layer covers
the upstream key pool, combos, quota overview and gateway
settings — all backed by Supabase, all behind Supabase Auth.
It also serves the read-only database browser
(GET /api/admin/database: row counts + recent rows for the 8 real
tables, encrypted key material stripped), the provider/lock
lists the panel's Providers & Fallback section renders
(GET /api/admin/providers, GET /api/admin/locks), and the
dashboard-generated central keys (POST/GET /api/admin/central-keys,
POST /api/admin/central-keys/{id}/revoke — migration 003;
the full key is returned exactly once, at creation).
Free-model discovery (migration 004): POST /api/admin/keys saves the
encrypted key immediately, then validates and probes free models in
a bounded background scan; GET /api/admin/keys exposes scan progress.
Only models with a successful real response probe are exposed to
central-key clients. (GET /api/admin/keys/{id}/verify re-runs
discovery; POST .../test also refreshes it); GET
/api/admin/central-key-models returns the same model list GET
/v1/models offers central-key clients, for the panel's Central
Key section. A failed discovery never blocks an add.
There is no separate management UI: the panel IS the admin UI
(LiteLLM's /ui was removed with LiteLLM itself, 2026-11-28).

Auth (every endpoint): the browser sends the Supabase JWT it got
from GoTrue login. The backend verifies it with GoTrue
(GET /auth/v1/user) and then checks the ``admins`` table for the
user id. A valid login that is not the admin gets 403. If the
admins table is empty (fresh install), every call gets 403 with a
setup hint — there is deliberately no auto-admin and no default
password (the 9Router '123456' lesson).

Keys are NEVER returned to the panel: responses carry only
last-4 + counters. A submitted key is encrypted (AES-256-GCM) in
Supabase first, then validated and response-probed in a bounded
background scan. It stays disabled until the checks pass. Plaintext
is held only in the worker and is never returned to the browser.

This module is HTTP-framework-free: ``dispatch()`` takes a
method/path/query/headers/body and returns
(status, headers, body-bytes). The gateway (server/gateway.py)
owns the socket; tests call dispatch() directly.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone

from . import crypto
from .discovery import discover_models
from .models import build_models_list
from .probes import probe_model
from .providers import GEMINI_FREE_CHAT_MODELS, GEMINI_MODEL_RPM_LIMITS, PROVIDERS, validate_key
from .quota import utc_today
from .store import Store, StoreError
from .supabase_client import SupabaseClient
from .supabase_client import SupabaseError

log = logging.getLogger("lite-llm.admin")

UTC = timezone.utc
_COMBO_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_PERIODS = {"today": 0, "24h": 1, "7d": 7, "30d": 30}

_MODEL_SCAN_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="free-model-scan")
_MODEL_SCAN_LOCK = threading.Lock()
_ACTIVE_MODEL_SCANS: set[str] = set()

# Dashboard-generated central keys (migration 003, docs/api-keys-design.md):
# `sk-gw-` + 42 base64url chars (48 total, ~252 bits from
# secrets.token_urlsafe(31)). The full key is returned exactly once,
# at creation, and never stored — only its SHA-256 hex + last4.
_CENTRAL_KEY_PREFIX = "sk-gw-"
_CENTRAL_KEY_RANDOM_BYTES = 31
_MIGRATION_003_HINT = (
    "central_keys table is missing — run supabase/migrations/003_gateway.sql "
    "in the Supabase SQL Editor, then retry"
)


def _run_parallel(tasks, max_workers=8):
    """Run zero-arg callables in parallel, results in order.

    Used by endpoints that fan out over many Supabase round-trips
    (database browser: 8 tables x 2 calls; overview: per-key daily
    usage). One PostgREST round-trip is ~50-150 ms, so 16 sequential
    calls cost ~2 s and the panel felt slow on every click.
    SupabaseStore is stateless per call (each request builds its own
    opener), so concurrent calls are safe; MemoryStore is dict
    reads/writes under the GIL. A single task runs inline, which
    keeps tracebacks readable in tests.
    """
    if len(tasks) <= 1:
        return [t() for t in tasks]
    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as pool:
        return list(pool.map(lambda t: t(), tasks))

# Tables the admin panel's Database section may browse. This is the
# complete list of REAL gateway tables (migrations 001+002) — the
# stray gw_* tables from a bad 2026-11-28 browser run are NOT here
# and are never read or displayed. Migration 003 adds a 9th real
# table, central_keys, which is DELIBERATELY excluded: this view
# renders every column except encrypted_key, and key_hash values
# have no business being displayed. Central keys are managed only
# through API Keys (list / create / revoke below). Rows are
# read-only; the panel has no edit/delete buttons for them.
_DB_TABLES = {
    "provider_keys": {
        "order": "created_at.desc",
        "description": "Upstream keys in the rotation pool (encrypted at rest; the panel only ever sees last-4).",
    },
    "model_locks": {
        "order": "created_at.desc",
        "description": "Per-model cooldown locks — one bad model never blocks a whole key.",
    },
    "usage_history": {
        "order": "created_at.desc",
        "description": "One row per request — the source of truth for all usage counters.",
    },
    "usage_ledger": {
        "order": "date.desc",
        "description": "Daily aggregate per (date, provider, model, key) — what the Quota page reads.",
    },
    "combos": {
        "order": "name.asc",
        "description": "Fallback chains: one virtual model name = one ordered list of provider/model steps.",
    },
    "admin_settings": {
        "order": "key.asc",
        "description": "Gateway settings (fallback strategy, paid toggle, budgets) — survives restarts.",
    },
    "providers": {
        "order": "id.asc",
        "description": "Upstream providers: default free model, daily cap, category (freeTier / paid / custom).",
    },
    "admins": {
        "order": "email.asc",
        "description": "Supabase Auth users allowed into this panel.",
    },
}
_DB_ROW_LIMIT = 25
# Columns that must never leave the server, even for the admin.
_DB_HIDDEN_COLUMNS = {"encrypted_key"}


class AdminAuthError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class AdminError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class AdminAPI:
    def __init__(
        self,
        store: Store,
        supabase: SupabaseClient,
        encryption_key: bytes,
        render_sync=None,
        discover=None,
        probe=None,
    ) -> None:
        self.store = store
        self.supabase = supabase
        self.encryption_key = encryption_key
        # Optional Render env-var mirror (server/render_sync.py):
        # an object with sync_add(provider, value) / sync_delete
        # (provider, value) returning render_sync dicts, or None
        # (mirror disabled — the panel says so). The mirror is
        # best-effort and NEVER fails a key add/delete; see
        # _sync_add_best_effort / _sync_delete_best_effort.
        self.render_sync = render_sync
        # Free-model discovery (server/discovery.py): a callable
        # (provider, key, base_url=None) -> discovery dict, or None
        # for the real implementation. Injected for tests so no
        # network call happens in the suite.
        self._discover = discover or discover_models
        self._probe = probe or probe_model

    def _probe_and_store(self, key_id: str, provider: str, plaintext: str,
                         models: list[str], *, batch: int = 3) -> dict:
        """Probe a bounded batch. Persist results in existing meta JSONB.

        A model remains 'listed' until a real non-empty chat response is
        observed. Retrying scans the next untested models, then failed ones.
        No automatic paid/custom probes and no unbounded quota drain.
        """
        row = self._get_key_or_404(key_id)
        meta = dict(row.get("meta") or {})
        previous = dict(meta.get("model_probes") or {})
        if provider not in ("openrouter", "nvidia_nim", "gemini"):
            return {"tested": [], "remaining": 0, "reason": "paid/custom provider requires manual use"}
        preferred = PROVIDERS.get(provider, {}).get("default_model")
        candidates = list(dict.fromkeys(([preferred] if preferred else []) +
                                         ([row.get("model")] if row.get("model") else []) + models))
        if provider == "openrouter":
            candidates = [m for m in candidates if m.endswith(":free")]
        elif provider == "gemini":
            candidates = [m for m in candidates if m in GEMINI_FREE_CHAT_MODELS]
            previous = {m: result for m, result in previous.items()
                        if m in GEMINI_FREE_CHAT_MODELS}
        # Refresh stale successes first. Retry a failed configured default
        # before exploring more catalog candidates: a transient 429 or a
        # too-small probe budget must not leave the user's chosen model
        # buried behind the rest of the list.
        now = datetime.now(UTC)
        stale = []
        for model in candidates:
            info = previous.get(model) or {}
            checked_at = info.get("checked_at")
            if info.get("status") == "working" and checked_at:
                try:
                    if (now - datetime.fromisoformat(checked_at)).total_seconds() > 86400:
                        stale.append(model)
                except (ValueError, TypeError):
                    stale.append(model)
        pending = [m for m in candidates if m not in previous]
        failed = [m for m in candidates if (previous.get(m) or {}).get("status") == "failed"]
        configured_default = str(row.get("model") or preferred or "")
        failed_default = [m for m in failed if m == configured_default]
        selected = (stale + failed_default + pending +
                    [m for m in failed if m != configured_default])[:batch]
        tested = []
        for model in selected:
            try:
                result = self._probe(provider, model, plaintext)
            except Exception:  # noqa: BLE001 — an upstream probe must not break key management
                log.exception("model probe failed for %s", provider)
                result = {"status": "failed", "reason": "probe could not complete"}
            # Store only bounded technical metadata. Never persist response text.
            safe = {k: result[k] for k in ("status", "http_status", "latency_ms", "reason") if k in result}
            safe["checked_at"] = datetime.now(UTC).isoformat()
            previous[model] = safe
            tested.append({"model": model, **safe})
            scan = dict(meta.get("model_scan") or {})
            if scan.get("status") == "checking":
                scan.update({
                    "stage": "testing models",
                    "completed": len(tested),
                    "total": len(selected),
                })
                meta["model_probes"] = previous
                meta["model_scan"] = scan
                self._patch_key_tolerant(key_id, {"meta": meta})
        meta["model_probes"] = previous
        saved = self._patch_key_tolerant(key_id, {"meta": meta})
        return {"tested": tested, "remaining": len([m for m in candidates if m not in previous]),
                "saved": saved}

    # -- Render env-var mirror (best-effort, never raises) -----------
    def _render_sync_status(self) -> dict:
        if self.render_sync is None:
            return {"enabled": False, "service_id": None}
        try:
            return self.render_sync.status()
        except Exception:  # noqa: BLE001 — status must never fail a call
            return {"enabled": False, "service_id": None}

    def _sync_add_best_effort(self, provider: str, key: str) -> dict:
        """Mirror an added key into Render env vars. The Supabase
        add already succeeded when this runs; any failure here only
        changes the render_sync dict the panel shows."""
        if self.render_sync is None:
            return {
                "status": "disabled",
                "env_var": None,
                "message": (
                    "Render sync is off — set RENDER_API_KEY on the "
                    "lite-llm-gateway service to mirror keys into "
                    "Render env vars automatically."
                ),
            }
        try:
            return self.render_sync.sync_add(provider, key)
        except Exception:  # noqa: BLE001 — mirror must never fail the add
            log.exception("render sync (add) failed unexpectedly")
            return {
                "status": "failed",
                "env_var": None,
                "message": (
                    "Render sync failed (unexpected error) — the key "
                    "is live from Supabase; it is NOT yet in Render "
                    "env vars."
                ),
            }

    def _sync_delete_best_effort(self, provider: str, key: str) -> dict:
        """Mirror a deleted key out of Render env vars (only when
        the env var's value matches exactly). Best-effort, as above."""
        if self.render_sync is None:
            return {
                "status": "disabled",
                "env_var": None,
                "message": (
                    "Render sync is off — the Render env var was not "
                    "checked; remove it in Render if it exists."
                ),
            }
        try:
            return self.render_sync.sync_delete(provider, key)
        except Exception:  # noqa: BLE001 — mirror must never fail the delete
            log.exception("render sync (delete) failed unexpectedly")
            return {
                "status": "failed",
                "env_var": None,
                "message": (
                    "Render sync failed (unexpected error) — the key "
                    "is deleted from Supabase but may still be in "
                    "Render env vars."
                ),
            }

    # -- free-model discovery (server/discovery.py) ----------------------
    def _patch_key_tolerant(self, key_id: str, patch: dict, minimal: dict | None = None) -> bool:
        """Update a key row, tolerating migration 004 not having run
        yet: if the full patch fails (unknown columns), retry with
        the minimal patch (pre-004 columns only). Returns True when
        some patch landed, False when nothing did. Never raises."""
        try:
            self.store.update_key(key_id, patch)
            return True
        except StoreError:
            if minimal is not None:
                try:
                    self.store.update_key(key_id, minimal)
                    return True
                except StoreError:
                    pass
            log.info("key patch failed even with pre-004 columns for %s", key_id)
            return False

    def _discover_and_store(
        self, key_id: str, provider: str, plaintext: str, base_url: str | None = None
    ) -> dict:
        """Run discovery for one key and persist the result on the
        row (best-effort: a missing 004 migration must not fail the
        add/verify/test that triggered it). Returns the discovery
        dict plus "saved" (whether the row was updated) and, when a
        verified list could not be saved, "save_error" telling the
        owner to run supabase/migrations/004_gateway.sql. Never
        raises. Never contains the key value."""
        try:
            result = self._discover(provider, plaintext, base_url=base_url)
        except Exception:  # noqa: BLE001 — discovery must never fail the add
            log.exception("model discovery failed unexpectedly for %s", provider)
            result = {
                "status": "failed",
                "models": [],
                "verified_at": None,
                "error": "discovery failed (unexpected error)",
            }
        if result["status"] == "verified":
            patch = {
                "discovered_models": result["models"],
                "models_verified_at": result["verified_at"],
                "models_status": "verified",
                "models_error": None,
            }
        else:
            patch = {
                "discovered_models": [],
                "models_status": "failed",
                "models_error": (result["error"] or "discovery failed")[:200],
            }
        try:
            self.store.update_key(key_id, patch)
            result["saved"] = True
        except StoreError:
            result["saved"] = False
            if result["status"] == "verified":
                result["save_error"] = (
                    "discovery ran but could not be saved — run "
                    "supabase/migrations/004_gateway.sql in the "
                    "Supabase SQL Editor, then click Verify again"
                )
        return result

    def _run_key_check(self, key_id: str) -> dict:
        """Validate one stored key (a real live check with the key)
        and refresh its discovered models. Returns {"key",
        "test_status", "message", "discovery"}. Raises AdminError
        (404/500) only when the row is missing or undecryptable.

        Discovery runs ONLY for a valid key: OpenRouter's /models
        endpoint is public and would list models for a dead key
        too, so storing its answer for an invalid key would lie
        about what the key can use."""
        key = self._get_key_or_404(key_id)
        try:
            plaintext = crypto.decrypt_key(key["encrypted_key"], self.encryption_key)
        except crypto.DecryptError as exc:
            raise AdminError(500, f"stored key cannot be decrypted: {exc}") from exc
        meta = key.get("meta") or {}
        base_url = meta.get("base_url") if isinstance(meta, dict) else None
        result = validate_key(key["provider"], plaintext, base_url=base_url)
        status = "active" if result.ok else "unavailable"
        if result.ok and key["provider"] == "openrouter" and result.daily_limit is not None:
            # Self-heal: validate_key used to read data.limit (the
            # key's USD credit cap — onboarding keys ship with
            # $100) as the daily request limit, so keys added
            # before the 2026-11-28 fix store a wrong daily_limit
            # (e.g. 100). Every Test/Verify re-reads the real
            # ceiling from free_model_daily_requests.limit and
            # corrects the row. Only OpenRouter's validate reads a
            # live limit; other providers keep their stored value.
            self._patch_key_tolerant(
                key_id, {"daily_limit": result.daily_limit}
            )
        if result.ok:
            discovery = self._discover_and_store(
                key_id, key["provider"], plaintext, base_url
            )
        else:
            discovery = {
                "status": "failed",
                "models": [],
                "verified_at": None,
                "error": result.message,
            }
            discovery["saved"] = self._patch_key_tolerant(
                key_id,
                {
                    "discovered_models": [],
                    "models_status": "failed",
                    "models_error": result.message[:200],
                },
            )
        return {
            "key": key,
            "test_status": status,
            "message": result.message,
            "discovery": discovery,
            "daily_limit": result.daily_limit if result.ok else None,
        }

    # -- dispatch ---------------------------------------------------------
    def dispatch(
        self, method: str, path: str, query: dict, headers: dict, body: bytes
    ) -> tuple[int, dict, bytes]:
        """Route one admin request. Returns (status, headers, body)."""
        try:
            user = self._require_admin(headers)
            data = self._parse_body(body)
            status, payload = self._route(method, path, query, data, user)
            return status, {"Content-Type": "application/json"}, _encode(payload)
        except AdminAuthError as exc:
            return exc.status, {"Content-Type": "application/json"}, _encode(
                {"error": {"message": exc.message, "code": exc.status}}
            )
        except AdminError as exc:
            return exc.status, {"Content-Type": "application/json"}, _encode(
                {"error": {"message": exc.message, "code": exc.status}}
            )
        except StoreError as exc:
            log.exception("store error on %s %s", method, path)
            return 503, {"Content-Type": "application/json"}, _encode(
                {"error": {"message": f"key store unavailable: {exc}", "code": 503}}
            )
        except Exception:  # noqa: BLE001 — never leak a stack trace to the panel
            log.exception("unhandled admin error on %s %s", method, path)
            return 500, {"Content-Type": "application/json"}, _encode(
                {"error": {"message": "internal error", "code": 500}}
            )

    # -- auth ---------------------------------------------------------------
    @staticmethod
    def _header(headers: dict, name: str) -> str:
        """Case-insensitive header lookup (real clients capitalise)."""
        wanted = name.lower()
        for key, value in headers.items():
            if key.lower() == wanted:
                return value
        return ""

    def _require_admin(self, headers: dict) -> dict:
        auth = self._header(headers, "authorization")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        if not token:
            raise AdminAuthError(401, "missing Authorization: Bearer token")
        user = self.supabase.verify_user(token)
        if user is None:
            raise AdminAuthError(401, "invalid or expired token")
        if not self.store.is_admin(str(user.get("id"))):
            # One store call in the common path (was: list_admins +
            # is_admin on every request). Only when the user is NOT
            # an admin do we check whether any admin exists at all,
            # to pick the right 403 message.
            if not self.store.list_admins():
                raise AdminAuthError(
                    403,
                    "no admin configured yet — insert your Supabase Auth user id "
                    "into public.admins (see README §1 step 5)",
                )
            raise AdminAuthError(403, "this account is not the gateway admin")
        return user

    @staticmethod
    def _parse_body(body: bytes) -> dict:
        if not body:
            return {}
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise AdminError(400, f"invalid JSON body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise AdminError(400, "body must be a JSON object")
        return parsed

    # -- routing --------------------------------------------------------------
    def _route(self, method, path, query, data, user):
        parts = [p for p in path.split("/") if p]
        # path is /api/admin/... -> parts[0:2] == ["api", "admin"]
        if len(parts) < 2 or parts[0] != "api" or parts[1] != "admin":
            raise AdminError(404, "not found")
        rest = parts[2:]

        if method == "GET" and rest == ["overview"]:
            return 200, self.overview()
        if method == "GET" and rest == ["health"]:
            return 200, self.health()
        if method == "GET" and rest == ["keys"]:
            rows = self.store.list_keys(active_only=False)
            self._resume_pending_model_scans(rows)
            return 200, {"keys": self._key_views(rows)}
        if method == "POST" and rest == ["keys"]:
            return 201, self.add_key(data)
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "test":
            return 200, self.test_key(rest[1])
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "verify":
            return 200, self.verify_key(rest[1])
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "probe":
            return 200, self.probe_key(rest[1])
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "render-sync":
            return 200, self.sync_key_to_render(rest[1])
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "toggle":
            return 200, self.toggle_key(rest[1], data)
        if method == "DELETE" and len(rest) == 2 and rest[0] == "keys":
            return 200, self.delete_key(rest[1])
        if method == "POST" and rest == ["providers"]:
            return 201, self.add_provider(data)
        if method == "GET" and rest == ["combos"]:
            return 200, {"combos": self.store.list_combos()}
        if method == "POST" and rest == ["combos"]:
            return 200, self.upsert_combo(data)
        if method == "DELETE" and len(rest) == 2 and rest[0] == "combos":
            return 200, {"deleted": self.store.delete_combo(rest[1])}
        if method == "GET" and rest == ["settings"]:
            return 200, {"settings": self.store.list_settings()}
        if method == "POST" and rest == ["settings"]:
            return 200, self.update_settings(data)
        if method == "POST" and rest == ["clear-locks"]:
            return 200, {"cleared": self.store.delete_all_locks()}
        if method == "GET" and rest == ["usage"]:
            return 200, self.usage(query.get("period", ["today"])[0])
        if method == "GET" and rest == ["diagnostics"]:
            return 200, self.diagnostics()
        if method == "GET" and rest == ["providers"]:
            return 200, {"providers": self.store.list_providers()}
        if method == "GET" and rest == ["locks"]:
            return 200, {"locks": self.store.list_locks()}
        if method == "GET" and rest == ["database"]:
            return 200, self.database()
        if method == "GET" and rest == ["central-key-models"]:
            return 200, self.central_key_models()
        if method == "GET" and rest == ["central-keys"]:
            return 200, {"central_keys": self.list_central_keys()}
        if method == "POST" and rest == ["central-keys"]:
            return 201, self.generate_central_key(data, user)
        if method == "POST" and len(rest) == 3 and rest[0] == "central-keys" and rest[2] == "revoke":
            return 200, self.revoke_central_key(rest[1])
        if method == "GET" and rest == ["guests"]:
            return 200, {"guests": self.list_guests()}
        if method == "POST" and rest == ["guests"]:
            return 201, self.create_guest(data, user)
        if method == "POST" and len(rest) == 3 and rest[0] == "guests" and rest[2] == "disable":
            return 200, self.disable_guest(rest[1])
        raise AdminError(404, f"unknown admin endpoint: {method} {path}")

    def list_guests(self) -> list[dict]:
        return [{"user_id": g.get("user_id"), "email": g.get("email"),
                 "is_active": g.get("is_active"), "created_at": g.get("created_at")}
                for g in self.store.list_guests()]

    def create_guest(self, data: dict, user: dict) -> dict:
        email = str(data.get("email") or "").strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
            raise AdminError(400, "enter a valid email address")
        if any(g.get("email", "").lower() == email for g in self.store.list_guests()):
            raise AdminError(409, "this email already has guest access")
        password = secrets.token_urlsafe(24)
        try:
            auth_user = self.supabase.create_user(email, password)
        except SupabaseError as exc:
            raise AdminError(502, "could not create guest login in Supabase Auth") from exc
        guest_id = str(auth_user["id"])
        try:
            row = self.store.insert_guest({"user_id": guest_id, "email": email,
                                           "created_by": str(user["id"]), "is_active": True})
        except Exception:
            try:
                self.supabase.delete_user(guest_id)
            except Exception:
                log.exception("could not roll back guest Auth user %s", guest_id)
            raise
        return {"user_id": guest_id, "email": email, "is_active": True,
                "password": password, "created_at": row.get("created_at")}

    def disable_guest(self, guest_id: str) -> dict:
        row = self.store.get_guest(guest_id)
        if not row:
            raise AdminError(404, "guest not found")
        updated = self.store.set_guest_active(guest_id, False)
        return {"user_id": guest_id, "email": row.get("email"), "is_active": False,
                "created_at": updated.get("created_at")}

    # -- endpoints --------------------------------------------------------------
    def overview(self) -> dict:
        today = utc_today()
        # One parallel batch instead of 5 sequential calls + the
        # per-key daily_used loop inside _key_views (see _run_parallel).
        keys_rows, requests_today, fallbacks, provider, combos = _run_parallel(
            [
                lambda: self.store.list_keys(active_only=False),
                lambda: self.store.requests_on_day(today),
                lambda: self.store.fallback_events_on_day(today),
                lambda: self.store.last_successful_provider(today),
                lambda: self.store.list_combos(),
            ]
        )
        self._resume_pending_model_scans(keys_rows)
        keys = self._key_views(rows=keys_rows)
        active = provider or next(
            (k["provider"] for k in keys if k["is_active"]), None
        )
        return {
            "requests_today": requests_today,
            "active_provider": active,
            "fallback_events_today": fallbacks,
            "keys": keys,
            "combos": combos,
            "render_sync": self._render_sync_status(),
        }

    def health(self) -> dict:
        return {
            "status": "ok",
            "supabase": self.supabase.ping(),
            "render_sync": self._render_sync_status(),
        }

    def database(self) -> dict:
        """Read-only browse of the 8 real gateway tables: row counts
        plus the most recent rows of each. Encrypted key material is
        stripped before anything leaves the server; the panel renders
        these rows read-only (no edit/delete actions exist). The
        per-table work runs in parallel (8 tables x 2 calls in one
        wave instead of 16 sequential round-trips — the Database
        section was the slowest click in the panel)."""
        tables = _run_parallel(
            [
                lambda name=name, spec=spec: self._database_table(name, spec)
                for name, spec in _DB_TABLES.items()
            ]
        )
        return {"tables": tables}

    def _database_table(self, name: str, spec: dict) -> dict:
        rows = [
            {k: v for k, v in row.items() if k not in _DB_HIDDEN_COLUMNS}
            for row in self.store.recent_rows(name, _DB_ROW_LIMIT, spec["order"])
        ]
        columns = sorted({key for row in rows for key in row})
        return {
            "name": name,
            "description": spec["description"],
            "count": self.store.count_rows(name),
            "columns": columns,
            "rows": rows,
        }

    def _key_views(self, rows=None) -> list[dict]:
        today = utc_today()
        if rows is None:
            rows = self.store.list_keys(active_only=False)
        # Daily usage per key in parallel (was: one sequential call
        # per key — the /keys and /overview endpoints paid N+1).
        used = _run_parallel(
            [lambda r=r: self.store.daily_used(str(r["id"]), today) for r in rows]
        )
        return [self._key_view(row, daily) for row, daily in zip(rows, used)]

    def _key_view(self, row: dict, daily_used: int | None = None) -> dict:
        if daily_used is None:
            daily_used = self.store.daily_used(str(row["id"]), utc_today())
        provider = row.get("provider")
        discovered_models = row.get("discovered_models") or []
        model_probes = (row.get("meta") or {}).get("model_probes") or {}
        if provider == "gemini":
            discovered_models = [m for m in discovered_models if m in GEMINI_FREE_CHAT_MODELS]
            model_probes = {m: value for m, value in model_probes.items()
                            if m in GEMINI_FREE_CHAT_MODELS}
        elif provider == "openrouter":
            discovered_models = [m for m in discovered_models
                                 if isinstance(m, str) and m.endswith(":free")]
            model_probes = {m: value for m, value in model_probes.items()
                            if isinstance(m, str) and m.endswith(":free")}
        return {
            "id": row.get("id"),
            "provider": provider,
            "label": row.get("label"),
            "key_last4": row.get("key_last4"),
            "status": row.get("status"),
            "is_active": bool(row.get("is_active")),
            "daily_used": daily_used,
            "daily_limit": None if provider == "gemini" else row.get("daily_limit"),
            "quota_note": (f"Google quota varies by project/model; gateway guardrail {GEMINI_MODEL_RPM_LIMITS.get(row.get('model'), 10)} RPM."
                           if provider == "gemini" else None),
            "last_error": row.get("last_error"),
            "model": row.get("model"),
            "litellm_deployment": row.get("litellm_deployment"),
            # Test-status dot (persisted on the row, survives reloads):
            # test_status 'unknown' = never tested (grey dot),
            # 'active' = last test passed (green), 'unavailable' =
            # last test failed (red, reason in last_error).
            "test_status": row.get("test_status", "unknown"),
            "last_tested_at": row.get("last_tested_at"),
            # Free-model discovery (migration 004; None/[] when the
            # migration has not run or the key was never verified).
            "discovered_models": discovered_models,
            "models_status": row.get("models_status", "unverified"),
            "models_verified_at": row.get("models_verified_at"),
            "models_error": row.get("models_error"),
            "model_probes": model_probes,
            "model_scan": (row.get("meta") or {}).get("model_scan") or None,
        }

    def add_key(self, data: dict) -> dict:
        provider = str(data.get("provider") or "").strip()
        label = str(data.get("label") or "").strip()
        key = str(data.get("key") or "")
        if provider not in PROVIDERS:
            raise AdminError(400, f"unknown provider: {provider!r}")
        if provider == "custom":
            raise AdminError(
                400,
                "custom providers need a base URL and model — use the "
                "'Add a custom provider' form (POST /api/admin/providers)",
            )
        if not label:
            raise AdminError(400, "label is required")
        if not key:
            raise AdminError(400, "key is required")

        entry = PROVIDERS[provider]
        model = str(entry["default_model"])
        scan = {
            "status": "checking",
            "stage": "validating key",
            "completed": 0,
            "total": 1,
        }
        row = self._insert_key_row(
            provider=provider,
            label=label,
            key=key,
            model=model,
            daily_limit=entry.get("daily_limit"),
            meta={"model_scan": scan},
            is_active=False,
            status="checking",
        )
        self._queue_model_scan(str(row["id"]), provider, key)
        view = self._key_view(row)
        view["render_sync"] = {
            "status": "manual",
            "message": (
                "Saved encrypted in Supabase. Render environment sync is optional "
                "and only runs when you choose Sync to Render."
            ),
        }
        return view

    def _queue_model_scan(self, key_id: str, provider: str, plaintext: str) -> None:
        with _MODEL_SCAN_LOCK:
            if key_id in _ACTIVE_MODEL_SCANS:
                return
            _ACTIVE_MODEL_SCANS.add(key_id)
        try:
            _MODEL_SCAN_EXECUTOR.submit(
                self._scan_added_key, key_id, provider, plaintext
            )
        except Exception:
            with _MODEL_SCAN_LOCK:
                _ACTIVE_MODEL_SCANS.discard(key_id)
            raise

    def _resume_pending_model_scans(self, rows: list[dict]) -> None:
        for row in rows:
            scan = (row.get("meta") or {}).get("model_scan") or {}
            if scan.get("status") != "checking":
                continue
            key_id = str(row.get("id") or "")
            if not key_id:
                continue
            try:
                plaintext = crypto.decrypt_key(
                    row["encrypted_key"], self.encryption_key
                )
            except (KeyError, crypto.DecryptError):
                self.store.update_key(
                    key_id, {"is_active": False, "status": "disabled"}
                )
                self._set_model_scan(key_id, {
                    "status": "failed",
                    "stage": "recovery",
                    "message": "Stored key could not be decrypted. Re-add it to continue.",
                })
                continue
            self._queue_model_scan(
                key_id, str(row.get("provider") or ""), plaintext
            )

    def _set_model_scan(self, key_id: str, state: dict) -> None:
        row = self.store.get_key(key_id)
        if not row:
            return
        meta = dict(row.get("meta") or {})
        updated = dict(state)
        updated["updated_at"] = datetime.now(UTC).isoformat()
        meta["model_scan"] = updated
        self._patch_key_tolerant(key_id, {"meta": meta})

    def _scan_added_key(self, key_id: str, provider: str, plaintext: str) -> None:
        try:
            self._set_model_scan(key_id, {
                "status": "checking",
                "stage": "validating key",
                "completed": 0,
                "total": 1,
            })
            result = validate_key(provider, plaintext)
            if not result.ok:
                self.store.update_key(
                    key_id, {"is_active": False, "status": "disabled"}
                )
                self._set_model_scan(key_id, {
                    "status": "failed",
                    "stage": "validation",
                    "message": result.message or "Provider rejected this key.",
                })
                return

            if result.daily_limit is not None:
                self.store.update_key(
                    key_id, {"daily_limit": result.daily_limit}
                )
            self._set_model_scan(key_id, {
                "status": "checking",
                "stage": "finding free models",
                "completed": 0,
                "total": 1,
            })
            discovery = self._discover_and_store(key_id, provider, plaintext)
            if discovery.get("status") != "verified":
                self.store.update_key(
                    key_id, {"is_active": False, "status": "disabled"}
                )
                self._set_model_scan(key_id, {
                    "status": "failed",
                    "stage": "finding free models",
                    "message": discovery.get("error") or "Model discovery failed.",
                })
                return

            if provider in ("openrouter", "nvidia_nim", "gemini"):
                models = discovery.get("models") or []
                batch = (
                    len(GEMINI_FREE_CHAT_MODELS) if provider == "gemini" else
                    3 if provider == "openrouter" else 1
                )
                self._set_model_scan(key_id, {
                    "status": "checking",
                    "stage": "testing real responses",
                    "completed": 0,
                    "total": min(len(models), batch),
                })
                probe = self._probe_and_store(
                    key_id, provider, plaintext, models, batch=batch
                )
                working = [
                    item for item in (probe.get("tested") or [])
                    if item.get("status") == "working"
                ]
                ready = bool(working)
                self.store.update_key(key_id, {
                    "is_active": ready,
                    "status": "active" if ready else "disabled",
                })
                remaining = int(probe.get("remaining") or 0)
                scan_status = "ready" if ready and remaining == 0 else (
                    "partial" if ready else "failed"
                )
                self._set_model_scan(key_id, {
                    "status": scan_status,
                    "stage": "complete",
                    "completed": len(probe.get("tested") or []),
                    "total": len(probe.get("tested") or []),
                    "working": len(working),
                    "remaining": remaining,
                    "message": (
                        f"{len(working)} model(s) returned a real response."
                        if ready and remaining == 0 else
                        f"{len(working)} model(s) returned a real response; "
                        f"{remaining} listed candidate(s) remain untested."
                        if ready else
                        "No model in this check returned a response. You can test the next batch."
                    ),
                })
                return

            self.store.update_key(
                key_id, {"is_active": True, "status": "active"}
            )
            self._set_model_scan(key_id, {
                "status": "ready",
                "stage": "complete",
                "message": "Provider key validated and added.",
            })
        except Exception:
            log.exception("background model scan failed for key %s", key_id)
            try:
                self.store.update_key(
                    key_id, {"is_active": False, "status": "disabled"}
                )
                self._set_model_scan(key_id, {
                    "status": "failed",
                    "stage": "scan",
                    "message": "The check stopped unexpectedly. Use Test to retry.",
                })
            except Exception:
                log.exception("could not save model scan failure for key %s", key_id)
        finally:
            with _MODEL_SCAN_LOCK:
                _ACTIVE_MODEL_SCANS.discard(key_id)

    def sync_key_to_render(self, key_id: str) -> dict:
        row = self._get_key_or_404(key_id)
        scan = (row.get("meta") or {}).get("model_scan") or {}
        if scan.get("status") == "checking":
            raise AdminError(409, "Wait for provider and model checks before syncing this key to Render.")
        if not row.get("is_active"):
            raise AdminError(409, "Only an enabled key can be synced to Render.")
        try:
            plaintext = crypto.decrypt_key(row["encrypted_key"], self.encryption_key)
        except crypto.DecryptError as exc:
            raise AdminError(500, "stored key cannot be decrypted") from exc
        return {
            "id": key_id,
            "render_sync": self._sync_add_best_effort(
                str(row.get("provider") or ""), plaintext
            ),
        }

    def add_provider(self, data: dict) -> dict:
        name = str(data.get("name") or "").strip()
        base_url = str(data.get("base_url") or "").strip()
        model = str(data.get("model") or "").strip()
        key = str(data.get("key") or "")
        if not name or not base_url or not model or not key:
            raise AdminError(400, "name, base_url, model and key are all required")
        if not base_url.startswith("https://"):
            raise AdminError(400, "base_url must start with https://")
        if not base_url.rstrip("/").endswith("/v1"):
            raise AdminError(400, "base_url must end in /v1")
        result = validate_key("custom", key, base_url=base_url)
        if not result.ok:
            raise AdminError(400, f"provider validation failed: {result.message}")
        row = self._insert_key_row(
            provider="custom",
            label=name,
            key=key,
            model=model,
            daily_limit=None,
            meta={"display_name": name, "base_url": base_url, "model": model},
        )
        # Custom providers have no Render env slot (seed.py never
        # seeds them), so the mirror reports "skipped" — Supabase
        # stays their only store. The field is attached anyway so
        # the panel can say so plainly. Discovery runs the same as
        # for built-in providers (base_url + "/models").
        view = self._key_view(row)
        view["render_sync"] = self._sync_add_best_effort("custom", key)
        view["discovery"] = self._discover_and_store(
            row["id"], "custom", key, base_url
        )
        return view

    def probe_key(self, key_id: str) -> dict:
        row = self._get_key_or_404(key_id)
        try:
            plaintext = crypto.decrypt_key(row["encrypted_key"], self.encryption_key)
        except crypto.DecryptError as exc:
            raise AdminError(500, "stored key cannot be decrypted") from exc
        result = self._probe_and_store(
            key_id, row["provider"], plaintext, row.get("discovered_models") or []
        )
        if any(item.get("status") == "working" for item in result.get("tested") or []):
            self.store.update_key(key_id, {"is_active": True, "status": "active"})
        return {"id": key_id, "probe": result,
                "model_probes": (self._get_key_or_404(key_id).get("meta") or {}).get("model_probes") or {}}

    def test_key(self, key_id: str) -> dict:
        """The panel's Test action: a real lightweight check with the
        decrypted key (providers.validate_key — one GET, no tokens
        spent), then a refresh of its discovered models. Writes
        test_status + last_tested_at on the row, so the panel's
        green/red dot reflects the LAST test and persists across
        reloads; a never-tested key has test_status 'unknown' (grey
        dot) and the failure reason lives in last_error (the dot's
        tooltip). The write tolerates migration 004 not having run
        yet (test_status/last_error are pre-004 columns)."""
        check = self._run_key_check(key_id)
        now = datetime.now(UTC).isoformat()
        failed = check["test_status"] != "active"
        self._patch_key_tolerant(
            key_id,
            {
                "test_status": check["test_status"],
                "last_error": check["message"][:200] if failed else None,
                "last_tested_at": now,
            },
            minimal={
                "test_status": check["test_status"],
                "last_error": check["message"][:200] if failed else None,
            },
        )
        return {
            "id": key_id,
            "test_status": check["test_status"],
            "last_tested_at": now,
            "message": check["message"],
            "discovery": check["discovery"],
            "daily_limit": check.get("daily_limit"),
        }

    def verify_key(self, key_id: str) -> dict:
        """The panel's Verify action (also auto-run when a key row is
        expanded while its models are unverified). The same live
        check as Test — validate the key, then refresh its
        discovered models — but the response is the refreshed key
        view, so the panel can render the model list. Verify also
        records the test result (it IS a live check with the key),
        so the status dot reflects it too."""
        check = self._run_key_check(key_id)
        now = datetime.now(UTC).isoformat()
        failed = check["test_status"] != "active"
        self._patch_key_tolerant(
            key_id,
            {
                "test_status": check["test_status"],
                "last_error": check["message"][:200] if failed else None,
                "last_tested_at": now,
            },
            minimal={
                "test_status": check["test_status"],
                "last_error": check["message"][:200] if failed else None,
            },
        )
        view = self._key_view(self._get_key_or_404(key_id))
        view["discovery"] = check["discovery"]
        return view

    def central_key_models(self) -> dict:
        """The model list a central key exposes (GET /v1/models),
        for the panel's Central Key section — so the owner sees
        exactly what a tool like AntiGravity will offer in its
        model picker when he pastes a central key there. Same
        builder as the gateway endpoint; no central key is needed
        (or held) here."""
        return {
            "models": build_models_list(self.store),
            "default_combo": "chat",
        }

    def toggle_key(self, key_id: str, data: dict) -> dict:
        key = self._get_key_or_404(key_id)
        is_active = data.get("is_active")
        if not isinstance(is_active, bool):
            raise AdminError(400, "is_active (boolean) is required")
        patch: dict = {"is_active": is_active}
        if is_active:
            scan = (key.get("meta") or {}).get("model_scan") or {}
            if scan.get("status") == "checking":
                raise AdminError(409, "This key is still being checked. Wait for the model scan to finish.")
            # Re-activating wipes all locks for the key (9Router
            # resetHealthStateOnActivation) and restores its status.
            self.store.delete_locks_for_key(key_id)
            patch.update({"status": "active", "backoff_level": 0})
        else:
            patch["status"] = "disabled"
        updated = self.store.update_key(key_id, patch)
        return self._key_view(updated or key)

    def delete_key(self, key_id: str) -> dict:
        key = self._get_key_or_404(key_id)
        # Decrypt BEFORE deleting: the mirror needs the plaintext to
        # match the Render env var's value exactly. A row that cannot
        # be decrypted simply skips the mirror (the Supabase delete
        # still goes ahead).
        try:
            plaintext = crypto.decrypt_key(
                key["encrypted_key"], self.encryption_key
            )
        except crypto.DecryptError:
            plaintext = None
        self.store.delete_key(key_id)
        result: dict = {"deleted": True, "id": key_id}
        if plaintext is not None:
            result["render_sync"] = self._sync_delete_best_effort(
                str(key.get("provider") or ""), plaintext
            )
        return result

    def upsert_combo(self, data: dict) -> dict:
        name = str(data.get("name") or "").strip()
        steps = data.get("steps")
        strategy = str(data.get("strategy") or "fallback")
        if not _COMBO_NAME_RE.match(name):
            raise AdminError(
                400, "combo name must match /^[A-Za-z0-9_.\\-]+$/ (no '/')"
            )
        if not isinstance(steps, list) or not steps or not all(isinstance(s, str) for s in steps):
            raise AdminError(400, "steps must be a non-empty list of 'provider/model' strings")
        if strategy not in ("fallback", "round-robin"):
            raise AdminError(400, f"unsupported strategy: {strategy!r}; use 'fallback' or 'round-robin'")
        return self.store.upsert_combo(
            {"name": name, "steps": steps, "strategy": strategy}
        )

    def update_settings(self, data: dict) -> dict:
        if not data:
            raise AdminError(400, "no settings provided")
        paid = data.get("paid_fallback_enabled")
        if paid is not None:
            if not isinstance(paid, dict) or not all(
                isinstance(v, bool) for v in paid.values()
            ):
                raise AdminError(
                    400, "paid_fallback_enabled must be an object of booleans"
                )
        for key, value in data.items():
            self.store.set_setting(key, value)
        return {"settings": self.store.list_settings()}

    def diagnostics(self) -> dict:
        """Operational sample: attempts, not distinct client requests.

        Each fallback writes an attempt to usage_history. Keep the payload
        bounded and exclude prompts, keys and raw provider error bodies.
        """
        rows = self.store.recent_rows("usage_history", 100, "created_at.desc")
        errors: dict[str, int] = {}
        successful = 0
        attempts = []
        traces: dict[str, list[dict]] = {}
        for row in rows:
            code = row.get("status_code")
            ok = isinstance(code, int) and 200 <= code < 300
            successful += int(ok)
            if not ok:
                label = str(row.get("error_type") or code or "unknown")[:40]
                errors[label] = errors.get(label, 0) + 1
            attempts.append({
                "created_at": row.get("created_at"),
                "provider": row.get("provider"), "model": row.get("model"),
                "status_code": code, "error_type": row.get("error_type"),
                "request_id": row.get("request_id"),
                "duration_ms": row.get("duration_ms"),
                "prompt_tokens": row.get("prompt_tokens"),
                "completion_tokens": row.get("completion_tokens"),
            })
            if row.get("request_id"):
                traces.setdefault(str(row["request_id"]), []).append({
                    "provider": row.get("provider"), "model": row.get("model"),
                    "status_code": code, "duration_ms": row.get("duration_ms"),
                })
        return {"sample_size": len(rows), "successful": successful,
                "failed": len(rows) - successful, "errors": errors,
                "attempts": attempts[:25],
                "fallback_traces": [{"request_id": rid, "steps": list(reversed(steps))}
                                    for rid, steps in traces.items() if len(steps) > 1][:5]}

    def usage(self, period: str) -> dict:
        days = _PERIODS.get(period)
        if days is None:
            raise AdminError(400, f"unknown period: {period!r} (today|24h|7d|30d)")
        today = utc_today()
        start = today - timedelta(days=days)
        rows = self.store.usage_summary(start, today)
        totals = {"requests": 0, "tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0}
        by_provider: dict[str, dict] = {}
        by_key: dict[str, dict] = {}
        by_model: dict[str, dict] = {}
        for row in rows:
            req = int(row.get("requests") or 0)
            totals["requests"] += req
            totals["tokens_in"] += int(row.get("tokens_in") or 0)
            totals["tokens_out"] += int(row.get("tokens_out") or 0)
            totals["cost_usd"] += float(row.get("cost_usd") or 0)
            for bucket, label in (
                (by_provider, row.get("provider")),
                (by_key, row.get("provider_key_id")),
                (by_model, f"{row.get('provider')}/{row.get('model')}"),
            ):
                cell = bucket.setdefault(
                    str(label), {"requests": 0, "tokens_in": 0, "tokens_out": 0}
                )
                cell["requests"] += req
                cell["tokens_in"] += int(row.get("tokens_in") or 0)
                cell["tokens_out"] += int(row.get("tokens_out") or 0)
        return {
            "period": period,
            "totals": totals,
            "by_provider": by_provider,
            "by_key": by_key,
            "by_model": by_model,
        }

    # -- central keys (dashboard-generated client keys) ------------------
    # Design: docs/api-keys-design.md. The full key is returned exactly
    # once, in the create response; only its SHA-256 hex + last4 are
    # stored. List/revoke never return the key or its hash. The
    # gateway accepts a generated key the same way it accepts the
    # master key (server/gateway.py _client_key_valid).

    def _central_keys_call(self, fn):
        """Run a store call, translating a missing central_keys table
        into the clear 503 that tells the owner to run migration 003
        (PostgREST PGRST205) instead of a cryptic 500."""
        try:
            return fn()
        except StoreError as exc:
            if "PGRST205" in str(exc):
                raise AdminError(503, _MIGRATION_003_HINT) from exc
            raise

    @staticmethod
    def _central_key_status(row: dict) -> str:
        if row.get("revoked_at"):
            return "revoked"
        expires_at = row.get("expires_at")
        if expires_at:
            try:
                if datetime.fromisoformat(str(expires_at)) <= datetime.now(UTC):
                    return "expired"
            except ValueError:
                return "expired"
        return "active"

    @classmethod
    def _central_key_view(cls, row: dict, full_key: str | None = None) -> dict:
        """Public view of a central key. ``full_key`` is passed ONLY
        by generate_central_key, at creation — never by list/revoke."""
        view = {
            "id": row.get("id"),
            "name": row.get("name"),
            "key_last4": row.get("key_last4"),
            "created_at": row.get("created_at"),
            "last_used_at": row.get("last_used_at"),
            "use_count": int(row.get("use_count") or 0),
            "expires_at": row.get("expires_at"),
            "revoked_at": row.get("revoked_at"),
            "status": cls._central_key_status(row),
        }
        if full_key is not None:
            view["key"] = full_key
        return view

    def list_central_keys(self) -> list[dict]:
        rows = self._central_keys_call(lambda: self.store.list_central_keys())
        return [self._central_key_view(row) for row in rows]

    def generate_central_key(self, data: dict, user: dict) -> dict:
        name = str(data.get("name") or "").strip()
        if not name:
            raise AdminError(400, "name is required")
        if len(name) > 100:
            raise AdminError(400, "name must be 100 characters or fewer")
        expires_at = None
        if data.get("expires_at"):
            try:
                expires_at = datetime.fromisoformat(str(data["expires_at"]))
            except ValueError as exc:
                raise AdminError(400, "expires_at must be an ISO timestamp") from exc
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if expires_at <= datetime.now(UTC):
                raise AdminError(400, "expires_at must be in the future")
            expires_at = expires_at.isoformat()
        # 48 chars total, ~252 bits of CSPRNG entropy. The full value
        # exists only in this scope and the create response below.
        full_key = _CENTRAL_KEY_PREFIX + secrets.token_urlsafe(
            _CENTRAL_KEY_RANDOM_BYTES
        )
        row = self._central_keys_call(
            lambda: self.store.insert_central_key(
                {
                    "id": str(uuid.uuid4()),
                    "name": name,
                    "key_hash": crypto.sha256_hex(full_key),
                    "key_last4": crypto.key_last4(full_key),
                    "created_by": str(user.get("id")) if user.get("id") else None,
                    "expires_at": expires_at,
                }
            )
        )
        # Log id + last4 only — never the full key.
        log.info(
            "central key created id=%s name=%s by=%s",
            row.get("id"),
            name,
            user.get("id"),
        )
        return self._central_key_view(row, full_key=full_key)

    def revoke_central_key(self, key_id: str) -> dict:
        row = self._central_keys_call(
            lambda: self.store.get_central_key(key_id)
        )
        if row is None:
            raise AdminError(404, f"no central key with id {key_id!r}")
        if row.get("revoked_at"):
            return self._central_key_view(row)
        updated = self._central_keys_call(
            lambda: self.store.update_central_key(
                key_id, {"revoked_at": datetime.now(UTC).isoformat()}
            )
        )
        log.info("central key revoked id=%s name=%s", key_id, row.get("name"))
        return self._central_key_view(updated or row)

    # -- internals ------------------------------------------------------------
    def _get_key_or_404(self, key_id: str) -> dict:
        key = self.store.get_key(key_id)
        if key is None:
            raise AdminError(404, f"no key with id {key_id!r}")
        return key

    def _insert_key_row(
        self, *, provider, label, key, model, daily_limit, meta,
        is_active: bool = True, status: str = "active",
    ) -> dict:
        key_id = str(uuid.uuid4())
        short = key_id.replace("-", "")[:8]
        deployment = f"{provider}-{short}"
        row = {
            "id": key_id,
            "provider": provider,
            "label": label,
            "encrypted_key": crypto.encrypt_key(key, self.encryption_key),
            "key_last4": crypto.key_last4(key),
            "priority": self._next_priority(provider),
            "is_active": is_active,
            "status": status,
            "daily_limit": daily_limit,
            "model": model,
            "litellm_deployment": deployment,
            "meta": meta,
        }
        return self.store.insert_key(row)

    def _next_priority(self, provider: str) -> int:
        rows = self.store.list_keys(provider=provider, active_only=False)
        if not rows:
            return 1
        return max(int(r.get("priority", 999)) for r in rows) + 1

def _encode(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


class GuestAPI(AdminAPI):
    """Small personal panel backed by a GuestStore, never global admin routes."""

    def __init__(self, scoped_store: Store, registry: Store, supabase: SupabaseClient,
                 encryption_key: bytes) -> None:
        super().__init__(scoped_store, supabase, encryption_key)
        self.registry = registry

    def _require_admin(self, headers: dict) -> dict:
        auth = self._header(headers, "authorization")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        user = self.supabase.verify_user(token) if token else None
        if not user:
            raise AdminAuthError(401, "invalid or expired token")
        guest = self.registry.get_guest(str(user.get("id")))
        if not guest or not guest.get("is_active") or str(user.get("id")) != self.store.user_id:
            raise AdminAuthError(403, "this account does not have guest access")
        return user

    def _route(self, method, path, query, data, user):
        rest = path.removeprefix("/api/guest/")
        reads = {"health", "overview", "keys", "usage", "diagnostics",
                 "central-keys", "central-key-models"}
        key_action = re.fullmatch(r"keys/[^/]+/(test|verify|probe|toggle)", rest)
        key_delete = re.fullmatch(r"keys/[^/]+", rest)
        revoke = re.fullmatch(r"central-keys/[^/]+/revoke", rest)
        allowed = ((method == "GET" and rest in reads) or
                   (method == "POST" and (rest in {"keys", "central-keys"} or key_action or revoke)) or
                   (method == "DELETE" and key_delete))
        if not allowed:
            raise AdminError(403, "this action is unavailable in a personal workspace")
        return super()._route(method, "/api/admin/" + rest, query, data, user)

    def add_key(self, data: dict) -> dict:
        if data.get("provider") not in ("openrouter", "nvidia_nim", "gemini"):
            raise AdminError(403, "personal workspaces accept free-tier providers only")
        return super().add_key(data)

    def _sync_add_best_effort(self, provider: str, key: str) -> dict:
        return {"status": "skipped", "message": "Personal keys stay in your private pool."}

    def _sync_delete_best_effort(self, provider: str, key: str) -> dict:
        return {"status": "skipped", "message": "Personal key removed from your pool."}
