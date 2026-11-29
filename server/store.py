"""Data-access layer: the ONLY module that knows Supabase tables.

Everything above this layer (router, admin API, quota, locks) talks
to a ``Store`` — a plain Python interface — and never to PostgREST
directly. That is the seam that makes the router unit-testable with
an in-memory fake and lets the storage move later without rewriting
the routing logic.

Two implementations live here:
  * ``SupabaseStore`` — the real one, over server.supabase_client.
  * ``MemoryStore`` — in-memory, same semantics, for tests and local
    development without a Supabase project. (server/tests/fakes.py
    subclasses it with scripted failures.)

Bytea handling: PostgREST represents bytea as a hex string
("\\x...") in JSON. The store converts at the boundary so callers
always see ``bytes`` for encrypted keys.

Usage bookkeeping (9Router §3.5, adapted): usage_history is the
source of truth; usage_ledger is a last-write snapshot, NOT an
aggregate — PostgREST's merge-duplicates upsert overwrites the
conflicting row, so its ``requests`` column is reset to 1 on
every write and must never be read as a total (2026-11-28 audit).
``daily_used()`` and ``usage_summary()`` therefore count and
aggregate usage_history directly. PostgREST cannot do all three
writes in one transaction, so they are sequential and ordered:
if the process dies between (1) and (2), the ledger is stale but
nothing that counts reads it.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

from .supabase_client import SupabaseClient, SupabaseError

UTC = timezone.utc


def _to_bytea_hex(blob: bytes) -> str:
    return "\\x" + blob.hex()


def _from_bytea_hex(value: object) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        text = value[2:] if value.startswith("\\x") else value
        return bytes.fromhex(text)
    raise ValueError(f"cannot decode bytea value: {value!r}")


def _utc_day_start(day: date) -> str:
    return datetime(day.year, day.month, day.day, tzinfo=UTC).isoformat()


def _utc_day_end(day: date) -> str:
    from datetime import timedelta

    nxt = day + timedelta(days=1)
    return datetime(nxt.year, nxt.month, nxt.day, tzinfo=UTC).isoformat()


def utc_today() -> date:
    return datetime.now(UTC).date()


class StoreError(Exception):
    """The store is unreachable or an operation failed."""


class Store:
    """Interface every store implementation must satisfy."""

    # -- provider keys ------------------------------------------------
    def list_keys(self, provider: str | None = None, active_only: bool = True) -> list[dict]:
        raise NotImplementedError

    def get_key(self, key_id: str) -> dict | None:
        raise NotImplementedError

    def find_key_by_deployment(self, deployment: str) -> dict | None:
        raise NotImplementedError

    def insert_key(self, row: dict) -> dict:
        raise NotImplementedError

    def update_key(self, key_id: str, patch: dict) -> dict:
        raise NotImplementedError

    def delete_key(self, key_id: str) -> bool:
        raise NotImplementedError

    # -- central keys (dashboard-generated client keys) --------------
    # The full key is NEVER stored: only its SHA-256 hex + last4.
    # See docs/api-keys-design.md. Deliberately NOT part of the
    # panel's Database browser (admin_api._DB_TABLES): that view
    # renders every column except encrypted_key, and key_hash values
    # have no business being displayed.
    def list_central_keys(self) -> list[dict]:
        raise NotImplementedError

    def get_central_key(self, key_id: str) -> dict | None:
        raise NotImplementedError

    def find_central_key_by_hash(self, key_hash: str) -> dict | None:
        """The active (revoked_at IS NULL) row for a key hash."""
        raise NotImplementedError

    def insert_central_key(self, row: dict) -> dict:
        raise NotImplementedError

    def update_central_key(self, key_id: str, patch: dict) -> dict:
        raise NotImplementedError

    def touch_central_key(self, key_id: str) -> dict:
        """Best-effort use stamp: last_used_at = now, use_count += 1."""
        raise NotImplementedError

    # -- model locks --------------------------------------------------
    def list_locks(self) -> list[dict]:
        raise NotImplementedError

    def upsert_lock(self, row: dict) -> dict:
        raise NotImplementedError

    def delete_lock(self, provider: str, model: str, key_id: str) -> None:
        raise NotImplementedError

    def delete_locks_for_key(self, key_id: str) -> None:
        raise NotImplementedError

    def delete_all_locks(self) -> int:
        raise NotImplementedError

    # -- usage ----------------------------------------------------------
    def record_usage(self, row: dict) -> None:
        raise NotImplementedError

    def daily_used(self, key_id: str, day: date) -> int:
        raise NotImplementedError

    def requests_on_day(self, day: date) -> int:
        raise NotImplementedError

    def fallback_events_on_day(self, day: date) -> int:
        raise NotImplementedError

    def last_successful_provider(self, day: date) -> str | None:
        raise NotImplementedError

    def usage_summary(self, start: date, end: date, key_ids: set[str] | None = None,
                      owner_user_id: str | None = None, scoped: bool = False) -> list[dict]:
        raise NotImplementedError

    # -- combos / settings / providers / admins -----------------------
    def list_combos(self) -> list[dict]:
        raise NotImplementedError

    def get_combo(self, name: str) -> dict | None:
        raise NotImplementedError

    def upsert_combo(self, row: dict) -> dict:
        raise NotImplementedError

    def delete_combo(self, name: str) -> bool:
        raise NotImplementedError

    def get_setting(self, key: str) -> object | None:
        raise NotImplementedError

    def set_setting(self, key: str, value: object) -> None:
        raise NotImplementedError

    def list_settings(self) -> dict:
        raise NotImplementedError

    def list_providers(self) -> list[dict]:
        raise NotImplementedError

    def get_provider(self, slug: str) -> dict | None:
        raise NotImplementedError

    def upsert_provider(self, row: dict) -> dict:
        raise NotImplementedError

    def is_admin(self, user_id: str) -> bool:
        raise NotImplementedError

    def list_admins(self) -> list[dict]:
        raise NotImplementedError

    def get_guest(self, user_id: str) -> dict | None:
        raise NotImplementedError

    def insert_guest(self, row: dict) -> dict:
        raise NotImplementedError

    def list_guests(self) -> list[dict]:
        raise NotImplementedError

    def set_guest_active(self, user_id: str, active: bool) -> dict:
        raise NotImplementedError

    # -- read-only database browser (admin panel) -------------------
    # The panel's Database section lists row counts + recent rows
    # for the 8 real tables. Only tables in admin_api._DB_TABLES
    # are ever requested; anything else is rejected there.
    def count_rows(self, table: str) -> int:
        raise NotImplementedError

    def recent_rows(self, table: str, limit: int, order: str) -> list[dict]:
        """Most recent rows, newest first. ``order`` is 'column.asc'
        or 'column.desc'. Never returns encrypted_key values — the
        admin API strips them before the panel sees a row."""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Supabase implementation
# ---------------------------------------------------------------------------
class SupabaseStore(Store):
    def __init__(self, client: SupabaseClient) -> None:
        self.client = client

    # -- helpers ------------------------------------------------------
    @staticmethod
    def _encode_key_row(row: dict) -> dict:
        row = dict(row)
        if isinstance(row.get("encrypted_key"), (bytes, bytearray)):
            row["encrypted_key"] = _to_bytea_hex(bytes(row["encrypted_key"]))
        return row

    @staticmethod
    def _decode_key_row(row: dict) -> dict:
        row = dict(row)
        if "encrypted_key" in row and row["encrypted_key"] is not None:
            row["encrypted_key"] = _from_bytea_hex(row["encrypted_key"])
        return row

    def _wrap(self, fn):
        try:
            return fn()
        except SupabaseError as exc:
            raise StoreError(str(exc)) from exc

    # -- provider keys ------------------------------------------------
    def list_keys(self, provider=None, active_only=True):
        filters: dict = {}
        if provider:
            filters["provider"] = f"eq.{provider}"
        if active_only:
            filters["is_active"] = "eq.true"
        rows = self._wrap(
            lambda: self.client.select(
                "provider_keys", filters=filters, order="priority.asc,created_at.asc"
            )
        )
        return [self._decode_key_row(r) for r in rows]

    def get_key(self, key_id):
        rows = self._wrap(
            lambda: self.client.select("provider_keys", filters={"id": f"eq.{key_id}"})
        )
        return self._decode_key_row(rows[0]) if rows else None

    def find_key_by_deployment(self, deployment):
        rows = self._wrap(
            lambda: self.client.select(
                "provider_keys", filters={"litellm_deployment": f"eq.{deployment}"}
            )
        )
        return self._decode_key_row(rows[0]) if rows else None

    def insert_key(self, row):
        created = self._wrap(
            lambda: self.client.insert("provider_keys", self._encode_key_row(row))
        )
        return self._decode_key_row(created)

    def update_key(self, key_id, patch):
        updated = self._wrap(
            lambda: self.client.update(
                "provider_keys",
                {"id": f"eq.{key_id}"},
                self._encode_key_row(patch),
            )
        )
        return self._decode_key_row(updated[0]) if updated else {}

    def delete_key(self, key_id):
        deleted = self._wrap(
            lambda: self.client.delete("provider_keys", {"id": f"eq.{key_id}"})
        )
        return bool(deleted)

    # -- central keys ---------------------------------------------------
    def list_central_keys(self):
        rows = self._wrap(
            lambda: self.client.select("central_keys", order="created_at.desc")
        )
        return [dict(r) for r in rows]

    def get_central_key(self, key_id):
        rows = self._wrap(
            lambda: self.client.select("central_keys", filters={"id": f"eq.{key_id}"})
        )
        return dict(rows[0]) if rows else None

    def find_central_key_by_hash(self, key_hash):
        rows = self._wrap(
            lambda: self.client.select(
                "central_keys",
                filters={"key_hash": f"eq.{key_hash}", "revoked_at": "is.null"},
            )
        )
        return dict(rows[0]) if rows else None

    def insert_central_key(self, row):
        return self._wrap(lambda: self.client.insert("central_keys", dict(row)))

    def update_central_key(self, key_id, patch):
        updated = self._wrap(
            lambda: self.client.update(
                "central_keys", {"id": f"eq.{key_id}"}, dict(patch)
            )
        )
        return dict(updated[0]) if updated else {}

    def touch_central_key(self, key_id):
        row = self.get_central_key(key_id)
        if row is None:
            return {}
        return self.update_central_key(
            key_id,
            {
                "last_used_at": datetime.now(UTC).isoformat(),
                "use_count": int(row.get("use_count") or 0) + 1,
            },
        )

    # -- model locks --------------------------------------------------
    def list_locks(self):
        return self._wrap(lambda: self.client.select("model_locks"))

    def upsert_lock(self, row):
        return self._wrap(
            lambda: self.client.upsert(
                "model_locks", row, on_conflict="provider,model,provider_key_id"
            )
        )

    def delete_lock(self, provider, model, key_id):
        self._wrap(
            lambda: self.client.delete(
                "model_locks",
                {
                    "provider": f"eq.{provider}",
                    "model": f"eq.{model}",
                    "provider_key_id": f"eq.{key_id}",
                },
            )
        )

    def delete_locks_for_key(self, key_id):
        self._wrap(
            lambda: self.client.delete(
                "model_locks", {"provider_key_id": f"eq.{key_id}"}
            )
        )

    def delete_all_locks(self):
        deleted = self._wrap(
            lambda: self.client.delete("model_locks", {"id": "not.is.null"})
        )
        return len(deleted)

    # -- usage ----------------------------------------------------------
    def record_usage(self, row):
        """Triple write: history row, daily ledger upsert, lifetime counter.

        NOTE (2026-11-28 audit): the ledger upsert below CANNOT
        increment — PostgREST ``resolution=merge-duplicates``
        OVERWRITES the conflicting row with the new values, so
        ``requests`` is reset to 1 on every write and the ledger is
        a last-write snapshot, NOT an aggregate. Nothing may count
        from it: ``daily_used()`` and ``usage_summary()`` read
        ``usage_history`` (one row per request — the source of
        truth) instead. The ledger write is kept only so the
        Database browser still shows recent per-key activity; its
        ``requests``/token columns must not be read as totals.
        """
        history = dict(row)
        history.pop("id", None)
        self._wrap(lambda: self.client.insert("usage_history", history))
        day = row["created_at"][:10] if isinstance(row.get("created_at"), str) else str(utc_today())
        ledger = {
            "date": day,
            "provider": row["provider"],
            "model": row["model"],
            "provider_key_id": row.get("provider_key_id"),
            "requests": 1,
            "tokens_in": row.get("prompt_tokens") or 0,
            "tokens_out": row.get("completion_tokens") or 0,
            "cached_tokens": row.get("cached_tokens") or 0,
            "cost_usd": row.get("cost_usd") or 0,
        }
        self._wrap(
            lambda: self.client.upsert(
                "usage_ledger",
                ledger,
                on_conflict="date,provider,model,provider_key_id",
            )
        )
        lifetime = self.get_setting("usage_lifetime") or {}
        total = int(lifetime.get("total_requests", 0)) + 1 if isinstance(lifetime, dict) else 1
        self._wrap(
            lambda: self.set_setting("usage_lifetime", {"total_requests": total})
        )

    def daily_used(self, key_id, day):
        """Requests one key made on one UTC day, counted from
        ``usage_history`` (one row per request).

        The ledger cannot answer this: its merge-duplicates upsert
        overwrites ``requests`` to 1 on every write (see
        record_usage). The count endpoint returns the exact total
        without fetching rows. On a count failure, fall back to
        fetching the day's rows and counting in Python; if that
        also fails, fail OPEN (return 0 — try the key; the
        provider's daily-cap 429 is the backstop, and a wrong 0
        must never 500 a chat request).
        """
        try:
            return self._wrap(
                lambda: self.client.count(
                    "usage_history",
                    filters={
                        "provider_key_id": f"eq.{key_id}",
                        "created_at": [
                            f"gte.{_utc_day_start(day)}",
                            f"lt.{_utc_day_end(day)}",
                        ],
                    },
                    strict=True,
                )
            )
        except StoreError:
            pass
        try:
            return self._count_history(key_id, day)
        except StoreError:
            return 0

    def _count_history(self, key_id, day):
        # PostgREST has no AND across two predicates on one column via
        # the dict interface, so filter by day in Python over a
        # single-column range query.
        rows = self._wrap(
            lambda: self.client.select(
                "usage_history",
                filters={
                    "provider_key_id": f"eq.{key_id}",
                    "created_at": f"gte.{_utc_day_start(day)}",
                },
                columns="id,created_at",
                limit=100000,
            )
        )
        end = _utc_day_end(day)
        return sum(1 for r in rows if str(r.get("created_at", "")) < end)

    def requests_on_day(self, day):
        return self._wrap(
            lambda: self.client.count(
                "usage_history",
                filters={"created_at": f"gte.{_utc_day_start(day)}"},
            )
        )

    def fallback_events_on_day(self, day):
        return self._wrap(
            lambda: self.client.count(
                "usage_history",
                filters={
                    "created_at": f"gte.{_utc_day_start(day)}",
                    "error_type": "not.is.null",
                },
            )
        )

    def last_successful_provider(self, day):
        # PostgREST cannot express a 200-299 range on one column via
        # the dict filter interface, so take the newest rows of the
        # day and check the status in Python.
        rows = self._wrap(
            lambda: self.client.select(
                "usage_history",
                filters={"created_at": f"gte.{_utc_day_start(day)}"},
                order="created_at.desc",
                limit=5,
                columns="provider,status_code",
            )
        )
        for row in rows:
            code = row.get("status_code")
            if isinstance(code, int) and 200 <= code < 300:
                return row.get("provider")
        return None

    def usage_summary(self, start, end, key_ids=None, owner_user_id=None, scoped=False):
        """Daily aggregates for [start, end], built from
        ``usage_history`` (one row per request) — the ledger's
        merge-duplicates upsert overwrites ``requests`` to 1, so
        its totals are wrong (see record_usage). Returns rows in
        the ledger's shape: date, provider, model,
        provider_key_id, requests, tokens_in, tokens_out,
        cached_tokens, cost_usd — newest date first. Bounded by
        the 5000-row fetch; at this gateway's volume that covers
        months of history."""
        if key_ids is not None and not key_ids:
            return []
        filters = {"created_at": f"gte.{_utc_day_start(start)}"}
        if key_ids is not None:
            filters["provider_key_id"] = "in.(" + ",".join(key_ids) + ")"
        if scoped:
            filters["owner_user_id"] = "is.null" if owner_user_id is None else f"eq.{owner_user_id}"
        rows = self._wrap(
            lambda: self.client.select(
                "usage_history",
                filters=filters,
                order="created_at.desc",
                limit=5000,
                columns=(
                    "id,created_at,provider,model,provider_key_id,"
                    "prompt_tokens,completion_tokens,cached_tokens,cost_usd"
                ),
            )
        )
        start_s, end_s = start.isoformat(), end.isoformat()
        cells: dict[tuple, dict] = {}
        for row in rows:
            day = str(row.get("created_at", ""))[:10]
            if day < start_s or day > end_s:
                continue
            key = (
                day,
                row.get("provider"),
                row.get("model"),
                row.get("provider_key_id"),
            )
            cell = cells.setdefault(
                key,
                {
                    "date": day,
                    "provider": row.get("provider"),
                    "model": row.get("model"),
                    "provider_key_id": row.get("provider_key_id"),
                    "requests": 0,
                    "tokens_in": 0,
                    "tokens_out": 0,
                    "cached_tokens": 0,
                    "cost_usd": 0,
                },
            )
            cell["requests"] += 1
            cell["tokens_in"] += int(row.get("prompt_tokens") or 0)
            cell["tokens_out"] += int(row.get("completion_tokens") or 0)
            cell["cached_tokens"] += int(row.get("cached_tokens") or 0)
            cell["cost_usd"] += float(row.get("cost_usd") or 0)
        return sorted(cells.values(), key=lambda c: str(c["date"]), reverse=True)

    # -- combos / settings / providers / admins -----------------------
    def list_combos(self):
        return self._wrap(lambda: self.client.select("combos", order="name.asc"))

    def get_combo(self, name):
        rows = self._wrap(
            lambda: self.client.select("combos", filters={"name": f"eq.{name}"})
        )
        return rows[0] if rows else None

    def upsert_combo(self, row):
        return self._wrap(
            lambda: self.client.upsert("combos", row, on_conflict="name")
        )

    def delete_combo(self, name):
        deleted = self._wrap(
            lambda: self.client.delete("combos", {"name": f"eq.{name}"})
        )
        return bool(deleted)

    def get_setting(self, key):
        rows = self._wrap(
            lambda: self.client.select(
                "admin_settings", filters={"key": f"eq.{key}"}, columns="value"
            )
        )
        return rows[0]["value"] if rows else None

    def set_setting(self, key, value):
        self._wrap(
            lambda: self.client.upsert(
                "admin_settings", {"key": key, "value": value}, on_conflict="key"
            )
        )

    def list_settings(self):
        rows = self._wrap(lambda: self.client.select("admin_settings"))
        return {r["key"]: r.get("value") for r in rows}

    def list_providers(self):
        return self._wrap(lambda: self.client.select("providers", order="id.asc"))

    def get_provider(self, slug):
        rows = self._wrap(
            lambda: self.client.select("providers", filters={"id": f"eq.{slug}"})
        )
        return rows[0] if rows else None

    def upsert_provider(self, row):
        return self._wrap(
            lambda: self.client.upsert("providers", row, on_conflict="id")
        )

    def is_admin(self, user_id):
        rows = self._wrap(
            lambda: self.client.select(
                "admins", filters={"user_id": f"eq.{user_id}"}, columns="user_id"
            )
        )
        return bool(rows)

    def list_admins(self):
        return self._wrap(lambda: self.client.select("admins", order="email.asc"))

    def get_guest(self, user_id):
        rows = self._wrap(lambda: self.client.select(
            "guest_accounts", filters={"user_id": f"eq.{user_id}"}))
        return rows[0] if rows else None

    def insert_guest(self, row):
        return self._wrap(lambda: self.client.insert("guest_accounts", row))

    def list_guests(self):
        return self._wrap(lambda: self.client.select("guest_accounts", order="created_at.desc"))

    def set_guest_active(self, user_id, active):
        rows = self._wrap(lambda: self.client.update(
            "guest_accounts", {"user_id": f"eq.{user_id}"}, {"is_active": active}))
        return rows[0] if rows else {}

    def recent_rows_for_keys(self, key_ids, limit=100):
        if not key_ids:
            return []
        # key_ids originate only from server-owned UUID rows, never user input.
        return self._wrap(lambda: self.client.select(
            "usage_history", filters={"provider_key_id": "in.(" + ",".join(key_ids) + ")"},
            order="created_at.desc", limit=limit))

    def recent_rows_for_owner(self, owner_user_id, limit=100):
        owner_filter = "is.null" if owner_user_id is None else f"eq.{owner_user_id}"
        return self._wrap(lambda: self.client.select(
            "usage_history", filters={"owner_user_id": owner_filter},
            order="created_at.desc", limit=limit))

    # -- read-only database browser (admin panel) -------------------
    def count_rows(self, table):
        return self._wrap(lambda: self.client.count(table))

    def recent_rows(self, table, limit, order):
        return self._wrap(
            lambda: self.client.select(table, order=order, limit=limit)
        )


# ---------------------------------------------------------------------------
# In-memory implementation (tests + local dev without Supabase)
# ---------------------------------------------------------------------------
class MemoryStore(Store):
    """Same semantics, plain dicts. No persistence — by design."""

    def __init__(self) -> None:
        self.keys: dict[str, dict] = {}
        self.locks: dict[tuple, dict] = {}
        self.history: list[dict] = []
        self.ledger: dict[tuple, dict] = {}
        self.combos: dict[str, dict] = {}
        self.settings: dict[str, object] = {}
        self.providers: dict[str, dict] = {}
        self.admins: dict[str, dict] = {}
        self.central_keys: dict[str, dict] = {}
        self.guests: dict[str, dict] = {}

    # -- keys -----------------------------------------------------------
    def list_keys(self, provider=None, active_only=True):
        rows = sorted(self.keys.values(), key=lambda r: (r.get("priority", 999), str(r.get("created_at", ""))))
        if provider:
            rows = [r for r in rows if r.get("provider") == provider]
        if active_only:
            rows = [r for r in rows if r.get("is_active", True)]
        return [dict(r) for r in rows]

    def get_key(self, key_id):
        row = self.keys.get(str(key_id))
        return dict(row) if row else None

    def find_key_by_deployment(self, deployment):
        for row in self.keys.values():
            if row.get("litellm_deployment") == deployment:
                return dict(row)
        return None

    def insert_key(self, row):
        import uuid

        row = dict(row)
        row.setdefault("id", str(uuid.uuid4()))
        self.keys[row["id"]] = row
        return dict(row)

    def update_key(self, key_id, patch):
        row = self.keys.get(str(key_id))
        if row is None:
            return {}
        row.update(patch)
        return dict(row)

    def delete_key(self, key_id):
        return self.keys.pop(str(key_id), None) is not None

    # -- central keys -----------------------------------------------------
    def list_central_keys(self):
        rows = sorted(
            self.central_keys.values(),
            key=lambda r: str(r.get("created_at", "")),
            reverse=True,
        )
        return [dict(r) for r in rows]

    def get_central_key(self, key_id):
        row = self.central_keys.get(str(key_id))
        return dict(row) if row else None

    def find_central_key_by_hash(self, key_hash):
        for row in self.central_keys.values():
            if row.get("key_hash") == key_hash and not row.get("revoked_at"):
                return dict(row)
        return None

    def insert_central_key(self, row):
        import uuid

        row = dict(row)
        row.setdefault("id", str(uuid.uuid4()))
        row.setdefault("created_at", datetime.now(UTC).isoformat())
        row.setdefault("use_count", 0)
        self.central_keys[row["id"]] = row
        return dict(row)

    def update_central_key(self, key_id, patch):
        row = self.central_keys.get(str(key_id))
        if row is None:
            return {}
        row.update(patch)
        return dict(row)

    def touch_central_key(self, key_id):
        row = self.central_keys.get(str(key_id))
        if row is None:
            return {}
        row["last_used_at"] = datetime.now(UTC).isoformat()
        row["use_count"] = int(row.get("use_count") or 0) + 1
        return dict(row)

    # -- locks ------------------------------------------------------------
    def list_locks(self):
        return [dict(v) for v in self.locks.values()]

    def upsert_lock(self, row):
        key = (row["provider"], row["model"], row.get("provider_key_id"))
        self.locks[key] = dict(row)
        return dict(row)

    def delete_lock(self, provider, model, key_id):
        self.locks.pop((provider, model, key_id), None)

    def delete_locks_for_key(self, key_id):
        for k in [k for k in self.locks if k[2] == key_id]:
            del self.locks[k]

    def delete_all_locks(self):
        count = len(self.locks)
        self.locks.clear()
        return count

    # -- usage ------------------------------------------------------------
    def record_usage(self, row):
        row = dict(row)
        row.setdefault("created_at", datetime.now(UTC).isoformat())
        self.history.append(row)
        day = str(row["created_at"])[:10]
        ledger_key = (day, row["provider"], row["model"], row.get("provider_key_id"))
        cell = self.ledger.setdefault(
            ledger_key,
            {"date": day, "provider": row["provider"], "model": row["model"],
             "provider_key_id": row.get("provider_key_id"), "requests": 0,
             "tokens_in": 0, "tokens_out": 0, "cached_tokens": 0, "cost_usd": 0},
        )
        cell["requests"] += 1
        cell["tokens_in"] += row.get("prompt_tokens") or 0
        cell["tokens_out"] += row.get("completion_tokens") or 0
        cell["cached_tokens"] += row.get("cached_tokens") or 0
        lifetime = self.settings.get("usage_lifetime") or {}
        total = int(lifetime.get("total_requests", 0)) + 1 if isinstance(lifetime, dict) else 1
        self.settings["usage_lifetime"] = {"total_requests": total}

    def daily_used(self, key_id, day):
        total = 0
        for (d, _p, _m, kid), cell in self.ledger.items():
            if d == day.isoformat() and kid == key_id:
                total += cell["requests"]
        return total

    def requests_on_day(self, day):
        start, end = _utc_day_start(day), _utc_day_end(day)
        return sum(1 for r in self.history if start <= str(r.get("created_at", "")) < end)

    def fallback_events_on_day(self, day):
        start, end = _utc_day_start(day), _utc_day_end(day)
        return sum(
            1
            for r in self.history
            if start <= str(r.get("created_at", "")) < end and r.get("error_type")
        )

    def last_successful_provider(self, day):
        start, end = _utc_day_start(day), _utc_day_end(day)
        for row in sorted(self.history, key=lambda r: str(r.get("created_at", "")), reverse=True):
            code = row.get("status_code")
            if start <= str(row.get("created_at", "")) < end and isinstance(code, int) and 200 <= code < 300:
                return row.get("provider")
        return None

    def usage_summary(self, start, end, key_ids=None, owner_user_id=None, scoped=False):
        if scoped:
            cells = {}
            for row in self.history:
                day = str(row.get("created_at", ""))[:10]
                if not (start.isoformat() <= day <= end.isoformat()):
                    continue
                if row.get("owner_user_id") != owner_user_id:
                    continue
                if key_ids is not None and row.get("provider_key_id") not in key_ids:
                    continue
                key = (day, row.get("provider"), row.get("model"), row.get("provider_key_id"))
                cell = cells.setdefault(key, {"date": day, "provider": row.get("provider"),
                    "model": row.get("model"), "provider_key_id": row.get("provider_key_id"),
                    "requests": 0, "tokens_in": 0, "tokens_out": 0,
                    "cached_tokens": 0, "cost_usd": 0})
                cell["requests"] += 1
                cell["tokens_in"] += int(row.get("prompt_tokens") or 0)
                cell["tokens_out"] += int(row.get("completion_tokens") or 0)
                cell["cached_tokens"] += int(row.get("cached_tokens") or 0)
                cell["cost_usd"] += float(row.get("cost_usd") or 0)
            return sorted(cells.values(), key=lambda c: c["date"], reverse=True)
        return [
            dict(cell)
            for (d, _p, _m, _k), cell in self.ledger.items()
            if start.isoformat() <= d <= end.isoformat() and
            (key_ids is None or _k in key_ids)
        ]

    # -- combos / settings / providers / admins -------------------------
    def list_combos(self):
        return [dict(v) for v in sorted(self.combos.values(), key=lambda r: r["name"])]

    def get_combo(self, name):
        row = self.combos.get(name)
        return dict(row) if row else None

    def upsert_combo(self, row):
        self.combos[row["name"]] = dict(row)
        return dict(row)

    def delete_combo(self, name):
        return self.combos.pop(name, None) is not None

    def get_setting(self, key):
        value = self.settings.get(key)
        return dict(value) if isinstance(value, dict) else value

    def set_setting(self, key, value):
        self.settings[key] = value

    def list_settings(self):
        return dict(self.settings)

    def list_providers(self):
        return [dict(v) for v in sorted(self.providers.values(), key=lambda r: r["id"])]

    def get_provider(self, slug):
        row = self.providers.get(slug)
        return dict(row) if row else None

    def upsert_provider(self, row):
        self.providers[row["id"]] = dict(row)
        return dict(row)

    def is_admin(self, user_id):
        return str(user_id) in self.admins

    def list_admins(self):
        return [dict(v) for v in sorted(self.admins.values(), key=lambda r: r.get("email", ""))]

    def get_guest(self, user_id):
        row = self.guests.get(str(user_id))
        return dict(row) if row else None

    def insert_guest(self, row):
        self.guests[str(row["user_id"])] = dict(row)
        return dict(row)

    def list_guests(self):
        return [dict(v) for v in self.guests.values()]

    def set_guest_active(self, user_id, active):
        if str(user_id) not in self.guests:
            return {}
        self.guests[str(user_id)]["is_active"] = active
        return dict(self.guests[str(user_id)])

    def recent_rows_for_keys(self, key_ids, limit=100):
        return sorted((dict(r) for r in self.history if r.get("provider_key_id") in key_ids),
                      key=lambda r: str(r.get("created_at", "")), reverse=True)[:limit]

    def recent_rows_for_owner(self, owner_user_id, limit=100):
        return sorted((dict(r) for r in self.history if r.get("owner_user_id") == owner_user_id),
                      key=lambda r: str(r.get("created_at", "")), reverse=True)[:limit]

    # -- read-only database browser (admin panel) -------------------
    _DB_TABLE_SOURCES = {
        "provider_keys": "keys",
        "model_locks": "locks",
        "usage_history": "history",
        "usage_ledger": "ledger",
        "combos": "combos",
        "admin_settings": "settings",
        "providers": "providers",
        "admins": "admins",
    }

    def _db_rows(self, table):
        source = self._DB_TABLE_SOURCES[table]
        if source == "keys":
            return [dict(v) for v in self.keys.values()]
        if source == "locks":
            return [dict(v) for v in self.locks.values()]
        if source == "history":
            return [dict(v) for v in self.history]
        if source == "ledger":
            return [dict(v) for v in self.ledger.values()]
        if source == "combos":
            return [dict(v) for v in self.combos.values()]
        if source == "settings":
            return [{"key": k, "value": v} for k, v in self.settings.items()]
        if source == "providers":
            return [dict(v) for v in self.providers.values()]
        return [dict(v) for v in self.admins.values()]

    def count_rows(self, table):
        return len(self._db_rows(table))

    def recent_rows(self, table, limit, order):
        column, _, direction = order.partition(".")
        rows = self._db_rows(table)
        rows.sort(key=lambda r: str(r.get(column, "")), reverse=(direction == "desc"))
        return rows[:limit]
