"""Per-user store boundary for an invited guest.

The service-role client bypasses RLS, so every guest operation goes through
this boundary. It refuses owner rows (owner_user_id NULL) and other guests'
rows. The same boundary is used by the guest admin panel and by its central
key's router. No mutable shared tenant selector exists on the Gateway.
"""
from __future__ import annotations

from .store import Store, StoreError


class GuestStore(Store):
    def __init__(self, base: Store, user_id: str | None) -> None:
        self.base = base
        self.user_id = str(user_id) if user_id is not None else None

    def _owns(self, row: dict | None) -> bool:
        return bool(row and row.get("owner_user_id") == self.user_id)

    def _key_ids(self) -> set[str]:
        return {str(k["id"]) for k in self.list_keys(active_only=False)}

    def _require_key(self, key_id: str) -> None:
        if not self.get_key(key_id):
            raise StoreError("key not found in this workspace")

    def list_keys(self, provider=None, active_only=True):
        return [k for k in self.base.list_keys(provider, active_only) if self._owns(k)]

    def get_key(self, key_id):
        row = self.base.get_key(key_id)
        return row if self._owns(row) else None

    def find_key_by_deployment(self, deployment):
        row = self.base.find_key_by_deployment(deployment)
        return row if self._owns(row) else None

    def insert_key(self, row):
        return self.base.insert_key({**row, "owner_user_id": self.user_id})

    def update_key(self, key_id, patch):
        self._require_key(key_id)
        return self.base.update_key(key_id, {k: v for k, v in patch.items() if k != "owner_user_id"})

    def delete_key(self, key_id):
        self._require_key(key_id)
        return self.base.delete_key(key_id)

    def list_central_keys(self):
        return [k for k in self.base.list_central_keys() if self._owns(k)]

    def get_central_key(self, key_id):
        row = self.base.get_central_key(key_id)
        return row if self._owns(row) else None

    def find_central_key_by_hash(self, key_hash):
        row = self.base.find_central_key_by_hash(key_hash)
        return row if self._owns(row) else None

    def insert_central_key(self, row):
        return self.base.insert_central_key({**row, "owner_user_id": self.user_id})

    def update_central_key(self, key_id, patch):
        if not self.get_central_key(key_id):
            raise StoreError("central key not found in this workspace")
        return self.base.update_central_key(key_id, {k: v for k, v in patch.items() if k != "owner_user_id"})

    def touch_central_key(self, key_id):
        if not self.get_central_key(key_id):
            raise StoreError("central key not found in this workspace")
        return self.base.touch_central_key(key_id)

    def list_locks(self):
        ids = self._key_ids()
        return [lock for lock in self.base.list_locks() if str(lock.get("provider_key_id")) in ids]

    def upsert_lock(self, row):
        self._require_key(str(row.get("provider_key_id")))
        return self.base.upsert_lock(row)

    def delete_lock(self, provider, model, key_id):
        self._require_key(key_id)
        return self.base.delete_lock(provider, model, key_id)

    def delete_locks_for_key(self, key_id):
        self._require_key(key_id)
        return self.base.delete_locks_for_key(key_id)

    def delete_all_locks(self):
        locks = self.list_locks()
        for lock in locks:
            self.base.delete_lock(lock["provider"], lock["model"], str(lock["provider_key_id"]))
        return len(locks)

    def record_usage(self, row):
        self._require_key(str(row.get("provider_key_id")))
        return self.base.record_usage({**row, "owner_user_id": self.user_id})

    def daily_used(self, key_id, day):
        self._require_key(key_id)
        return self.base.daily_used(key_id, day)

    def requests_on_day(self, day):
        return sum(int(r.get("requests") or 0) for r in self.usage_summary(day, day))

    def fallback_events_on_day(self, day):
        return sum(1 for r in self.recent_rows("usage_history", 1000, "created_at.desc")
                   if str(r.get("created_at", ""))[:10] == day.isoformat() and r.get("error_type"))

    def last_successful_provider(self, day):
        for row in self.recent_rows("usage_history", 100, "created_at.desc"):
            code = row.get("status_code")
            if (str(row.get("created_at", ""))[:10] == day.isoformat() and
                    isinstance(code, int) and 200 <= code < 300):
                return row.get("provider")
        return None

    def usage_summary(self, start, end):
        return self.base.usage_summary(start, end, owner_user_id=self.user_id, scoped=True)

    def list_combos(self):
        steps = [f"{k['provider']}/{k['model']}" for k in self.list_keys()
                 if k.get("model") and k.get("provider") in ("openrouter", "nvidia_nim", "gemini")]
        return [{"name": "chat", "steps": list(dict.fromkeys(steps)), "strategy": "fallback"}] if steps else []

    def get_combo(self, name):
        combos = self.list_combos() if name == "chat" else []
        return combos[0] if combos else None

    def upsert_combo(self, row):
        raise StoreError("guest cannot edit routing")

    def delete_combo(self, name):
        raise StoreError("guest cannot edit routing")

    def get_setting(self, key):
        return self.list_settings().get(key)

    def set_setting(self, key, value):
        raise StoreError("guest cannot edit global settings")

    def list_settings(self):
        return {"paid_fallback_enabled": {"grok": False},
                "fallback_strategy": {"default": "fill-first"},
                "central_key_daily_budget": {"requests_per_day": 500}}

    def list_providers(self):
        return self.base.list_providers()

    def get_provider(self, slug):
        return self.base.get_provider(slug)

    def upsert_provider(self, row):
        raise StoreError("guest cannot edit providers")

    def is_admin(self, user_id):
        return False

    def list_admins(self):
        return []

    def count_rows(self, table):
        raise StoreError("database browser unavailable to guests")

    def recent_rows(self, table, limit, order):
        if table != "usage_history" or order != "created_at.desc":
            raise StoreError("database browser unavailable to guests")
        if hasattr(self.base, "recent_rows_for_owner"):
            return self.base.recent_rows_for_owner(self.user_id, limit)
        raise StoreError("scoped usage query unavailable")


class OwnerStore(GuestStore):
    """Legacy owner rows have a NULL owner_user_id; never route guest keys."""

    def __init__(self, base: Store) -> None:
        super().__init__(base, None)

    def list_combos(self):
        return self.base.list_combos()

    def get_combo(self, name):
        return self.base.get_combo(name)

    def upsert_combo(self, row):
        return self.base.upsert_combo(row)

    def delete_combo(self, name):
        return self.base.delete_combo(name)

    def get_setting(self, key):
        return self.base.get_setting(key)

    def set_setting(self, key, value):
        return self.base.set_setting(key, value)

    def list_settings(self):
        return self.base.list_settings()

    def upsert_provider(self, row):
        return self.base.upsert_provider(row)

    def is_admin(self, user_id):
        return self.base.is_admin(user_id)

    def list_admins(self):
        return self.base.list_admins()

    def get_guest(self, user_id):
        return self.base.get_guest(user_id)

    def insert_guest(self, row):
        return self.base.insert_guest(row)

    def list_guests(self):
        return self.base.list_guests()

    def set_guest_active(self, user_id, active):
        return self.base.set_guest_active(user_id, active)

    def count_rows(self, table):
        return self.base.count_rows(table)

    def recent_rows(self, table, limit, order):
        if table == "usage_history" and order == "created_at.desc":
            return super().recent_rows(table, limit, order)
        return self.base.recent_rows(table, limit, order)
