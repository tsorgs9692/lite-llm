"""Thin admin backend — the /api/admin/* endpoints.

The admin panel (admin/app.js) calls these. This layer covers
the upstream key pool, combos, quota overview and gateway
settings — all backed by Supabase, all behind Supabase Auth.
It also serves the read-only database browser
(GET /api/admin/database: row counts + recent rows for the 8 real
tables, encrypted key material stripped) and the provider/lock
lists the panel's Providers & Fallback section renders
(GET /api/admin/providers, GET /api/admin/locks).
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
last-4 + counters. A key is sent to the backend only on add,
over TLS, validated live against its provider, then encrypted
(AES-256-GCM) before storage.

This module is HTTP-framework-free: ``dispatch()`` takes a
method/path/query/headers/body and returns
(status, headers, body-bytes). The gateway (server/gateway.py)
owns the socket; tests call dispatch() directly.
"""
from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import date, datetime, timedelta, timezone

from . import crypto
from .providers import PROVIDERS, validate_key
from .quota import utc_today
from .store import Store, StoreError
from .supabase_client import SupabaseClient

log = logging.getLogger("lite-llm.admin")

UTC = timezone.utc
_COMBO_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_PERIODS = {"today": 0, "24h": 1, "7d": 7, "30d": 30}

# Tables the admin panel's Database section may browse. This is the
# complete list of REAL gateway tables (migrations 001+002) — the
# stray gw_* tables from a bad 2026-11-28 browser run are NOT here
# and are never read or displayed. Rows are read-only; the panel
# has no edit/delete buttons for them.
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
    ) -> None:
        self.store = store
        self.supabase = supabase
        self.encryption_key = encryption_key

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
        if not self.store.list_admins():
            raise AdminAuthError(
                403,
                "no admin configured yet — insert your Supabase Auth user id "
                "into public.admins (see README §1 step 5)",
            )
        if not self.store.is_admin(str(user.get("id"))):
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
            return 200, {"keys": self._key_views()}
        if method == "POST" and rest == ["keys"]:
            return 201, self.add_key(data)
        if method == "POST" and len(rest) == 3 and rest[0] == "keys" and rest[2] == "test":
            return 200, self.test_key(rest[1])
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
        if method == "GET" and rest == ["providers"]:
            return 200, {"providers": self.store.list_providers()}
        if method == "GET" and rest == ["locks"]:
            return 200, {"locks": self.store.list_locks()}
        if method == "GET" and rest == ["database"]:
            return 200, self.database()
        raise AdminError(404, f"unknown admin endpoint: {method} {path}")

    # -- endpoints --------------------------------------------------------------
    def overview(self) -> dict:
        today = utc_today()
        keys = self._key_views()
        active = None
        provider = self.store.last_successful_provider(today)
        if provider:
            active = provider
        elif keys:
            active = next((k["provider"] for k in keys if k["is_active"]), None)
        return {
            "requests_today": self.store.requests_on_day(today),
            "active_provider": active,
            "fallback_events_today": self.store.fallback_events_on_day(today),
            "keys": keys,
            "combos": self.store.list_combos(),
        }

    def health(self) -> dict:
        return {
            "status": "ok",
            "supabase": self.supabase.ping(),
        }

    def database(self) -> dict:
        """Read-only browse of the 8 real gateway tables: row counts
        plus the most recent rows of each. Encrypted key material is
        stripped before anything leaves the server; the panel renders
        these rows read-only (no edit/delete actions exist)."""
        tables = []
        for name, spec in _DB_TABLES.items():
            rows = [
                {k: v for k, v in row.items() if k not in _DB_HIDDEN_COLUMNS}
                for row in self.store.recent_rows(
                    name, _DB_ROW_LIMIT, spec["order"]
                )
            ]
            columns = sorted({key for row in rows for key in row})
            tables.append(
                {
                    "name": name,
                    "description": spec["description"],
                    "count": self.store.count_rows(name),
                    "columns": columns,
                    "rows": rows,
                }
            )
        return {"tables": tables}

    def _key_views(self) -> list[dict]:
        today = utc_today()
        views = []
        for key in self.store.list_keys(active_only=False):
            views.append(
                {
                    "id": key.get("id"),
                    "provider": key.get("provider"),
                    "label": key.get("label"),
                    "key_last4": key.get("key_last4"),
                    "status": key.get("status"),
                    "is_active": bool(key.get("is_active")),
                    "daily_used": self.store.daily_used(str(key["id"]), today),
                    "daily_limit": key.get("daily_limit"),
                    "last_error": key.get("last_error"),
                    "model": key.get("model"),
                    "litellm_deployment": key.get("litellm_deployment"),
                }
            )
        return views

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
        result = validate_key(provider, key)
        if not result.ok:
            raise AdminError(400, f"key validation failed: {result.message}")
        model = str(entry["default_model"])
        row = self._insert_key_row(
            provider=provider,
            label=label,
            key=key,
            model=model,
            daily_limit=result.daily_limit if result.daily_limit is not None else entry.get("daily_limit"),
            meta={},
        )
        # No registration step: the router resolves store rows at
        # request time, so the key joins the rotation immediately.
        return self._key_view(row)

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
        return self._key_view(row)

    def test_key(self, key_id: str) -> dict:
        key = self._get_key_or_404(key_id)
        try:
            plaintext = crypto.decrypt_key(key["encrypted_key"], self.encryption_key)
        except crypto.DecryptError as exc:
            raise AdminError(500, f"stored key cannot be decrypted: {exc}") from exc
        meta = key.get("meta") or {}
        base_url = meta.get("base_url") if isinstance(meta, dict) else None
        result = validate_key(key["provider"], plaintext, base_url=base_url)
        status = "active" if result.ok else "unavailable"
        self.store.update_key(
            key_id,
            {
                "test_status": status,
                "last_error": None if result.ok else result.message[:200],
            },
        )
        return {"id": key_id, "test_status": status, "message": result.message}

    def toggle_key(self, key_id: str, data: dict) -> dict:
        key = self._get_key_or_404(key_id)
        is_active = data.get("is_active")
        if not isinstance(is_active, bool):
            raise AdminError(400, "is_active (boolean) is required")
        patch: dict = {"is_active": is_active}
        if is_active:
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
        self.store.delete_key(key_id)
        return {"deleted": True, "id": key_id}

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
        if strategy not in ("fallback", "round-robin", "smart", "fusion"):
            raise AdminError(400, f"unknown strategy: {strategy!r}")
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

    # -- internals ------------------------------------------------------------
    def _get_key_or_404(self, key_id: str) -> dict:
        key = self.store.get_key(key_id)
        if key is None:
            raise AdminError(404, f"no key with id {key_id!r}")
        return key

    def _key_view(self, row: dict) -> dict:
        today = utc_today()
        return {
            "id": row.get("id"),
            "provider": row.get("provider"),
            "label": row.get("label"),
            "key_last4": row.get("key_last4"),
            "status": row.get("status"),
            "is_active": bool(row.get("is_active")),
            "daily_used": self.store.daily_used(str(row["id"]), today),
            "daily_limit": row.get("daily_limit"),
            "last_error": row.get("last_error"),
            "model": row.get("model"),
            "litellm_deployment": row.get("litellm_deployment"),
        }

    def _insert_key_row(
        self, *, provider, label, key, model, daily_limit, meta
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
            "is_active": True,
            "status": "active",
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
