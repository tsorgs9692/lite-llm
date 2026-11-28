"""Tests for the usage-counting fix (2026-11-28 audit).

The bug: ``SupabaseStore.record_usage`` upserts the usage_ledger
with PostgREST ``resolution=merge-duplicates`` and
``requests: 1`` — merge-duplicates OVERWRITES the conflicting row,
so the ledger's ``requests`` column is reset to 1 on every write
and the ledger is a last-write snapshot, not an aggregate. The old
``daily_used()`` summed the ledger, so a key that had made 3
requests in a day reported ``daily_used == 1`` and the self-counted
daily quota (OpenRouter 50/day) effectively never tripped; a capped
key was only excluded after the provider 429'd it, and then only
until its backoff lock (max 5 min) expired.

The fix: ``daily_used()`` and ``usage_summary()`` read
``usage_history`` (one row per request — the source of truth)
instead of the ledger. These tests pin that with a fake PostgREST
client that reproduces merge-duplicates overwrite semantics, so a
regression cannot hide behind the MemoryStore (whose ledger
increments correctly and is why the bug escaped the suite).
"""
import unittest
from datetime import date, datetime, timezone

from ..store import SupabaseStore
from ..supabase_client import SupabaseError

UTC = timezone.utc
DAY = date(2026, 11, 28)
KEY_ID = "key-1"


class FakePostgrest:
    """In-memory PostgREST stand-in with FAITHFUL upsert semantics.

    upsert() with merge-duplicates overwrites every column of the
    conflicting row with the new row's values — exactly what the
    real API does, and exactly what makes the ledger unusable as
    a counter. select()/count() filter rows in Python over the
    stored tables.
    """

    def __init__(self):
        self.tables: dict[str, list[dict]] = {
            "usage_history": [],
            "usage_ledger": [],
            "admin_settings": [],
        }
        self.fail_count = False
        self.fail_select = False

    # -- predicate matching -------------------------------------------
    @staticmethod
    def _match(row: dict, filters: dict) -> bool:
        for column, predicate in (filters or {}).items():
            predicates = predicate if isinstance(predicate, list) else [predicate]
            value = str(row.get(column, ""))
            for pred in predicates:
                op, _, arg = str(pred).partition(".")
                if op == "eq" and value != arg:
                    return False
                if op == "gte" and value < arg:
                    return False
                if op == "lt" and not value < arg:
                    return False
                if op == "is" and arg == "null" and row.get(column) is not None:
                    return False
        return True

    def _rows(self, table: str) -> list[dict]:
        return self.tables.setdefault(table, [])

    # -- the client interface ------------------------------------------
    def select(self, table, *, filters=None, order=None, limit=None, columns="*"):
        if self.fail_select:
            raise SupabaseError("simulated select failure")
        rows = [dict(r) for r in self._rows(table) if self._match(r, filters)]
        if order:
            column, _, direction = order.partition(".")
            rows.sort(
                key=lambda r: str(r.get(column, "")),
                reverse=(direction == "desc"),
            )
        if limit is not None:
            rows = rows[:limit]
        return rows

    def insert(self, table, row, *, returning="representation"):
        stored = dict(row)
        self._rows(table).append(stored)
        return stored

    def update(self, table, filters, patch):
        updated = []
        for row in self._rows(table):
            if self._match(row, filters):
                row.update(patch)
                updated.append(dict(row))
        return updated

    def upsert(self, table, row, *, on_conflict, returning="representation"):
        conflict = [c.strip() for c in on_conflict.split(",")]
        for existing in self._rows(table):
            if all(str(existing.get(c)) == str(row.get(c)) for c in conflict):
                # merge-duplicates: the new row OVERWRITES the old one.
                existing.update(dict(row))
                return dict(existing)
        stored = dict(row)
        self._rows(table).append(stored)
        return stored

    def delete(self, table, filters):
        kept, deleted = [], []
        for row in self._rows(table):
            (deleted if self._match(row, filters) else kept).append(row)
        self.tables[table] = kept
        return [dict(r) for r in deleted]

    def count(self, table, *, filters=None, strict=False):
        if self.fail_count:
            if strict:
                raise SupabaseError("simulated count failure")
            return 0
        return sum(1 for r in self._rows(table) if self._match(r, filters))

    def ping(self):
        return True

    def rpc(self, function, args):
        raise SupabaseError("no such function")

    def verify_user(self, access_token):
        return None


def _usage_row(key_id=KEY_ID, day=DAY, hour=10, model="m1", tokens=10):
    return {
        "created_at": datetime(day.year, day.month, day.day, hour, tzinfo=UTC).isoformat(),
        "provider": "openrouter",
        "model": model,
        "provider_key_id": key_id,
        "endpoint": "/v1/chat/completions",
        "prompt_tokens": tokens,
        "completion_tokens": tokens,
        "cached_tokens": 0,
        "cost_usd": 0,
        "status_code": 200,
        "error_type": None,
        "estimated": False,
    }


class TestDailyUsedCountsHistory(unittest.TestCase):
    def setUp(self):
        self.client = FakePostgrest()
        self.store = SupabaseStore(self.client)

    def test_three_requests_count_as_three_despite_ledger_overwrite(self):
        for hour in (10, 11, 12):
            self.store.record_usage(_usage_row(hour=hour))
        # The ledger row itself proves the overwrite: requests == 1.
        ledger = self.client.tables["usage_ledger"]
        self.assertEqual(len(ledger), 1)
        self.assertEqual(ledger[0]["requests"], 1)
        # But the quota counter must see all three requests.
        self.assertEqual(self.store.daily_used(KEY_ID, DAY), 3)

    def test_other_days_do_not_count(self):
        self.store.record_usage(_usage_row(hour=10))
        self.assertEqual(self.store.daily_used(KEY_ID, date(2026, 11, 27)), 0)
        self.assertEqual(self.store.daily_used(KEY_ID, date(2026, 11, 29)), 0)

    def test_other_keys_do_not_count(self):
        self.store.record_usage(_usage_row(hour=10))
        self.assertEqual(self.store.daily_used("key-2", DAY), 0)

    def test_count_failure_falls_back_to_history_fetch(self):
        for hour in (10, 11):
            self.store.record_usage(_usage_row(hour=hour))
        self.client.fail_count = True
        self.assertEqual(self.store.daily_used(KEY_ID, DAY), 2)

    def test_total_failure_fails_open_with_zero(self):
        self.store.record_usage(_usage_row(hour=10))
        self.client.fail_count = True
        self.client.fail_select = True
        self.assertEqual(self.store.daily_used(KEY_ID, DAY), 0)


class TestUsageSummaryAggregatesHistory(unittest.TestCase):
    def setUp(self):
        self.client = FakePostgrest()
        self.store = SupabaseStore(self.client)

    def test_summary_totals_come_from_history(self):
        self.store.record_usage(_usage_row(hour=10, model="m1", tokens=10))
        self.store.record_usage(_usage_row(hour=11, model="m1", tokens=20))
        self.store.record_usage(_usage_row(hour=12, model="m2", tokens=5))
        rows = self.store.usage_summary(date(2026, 11, 28), date(2026, 11, 28))
        self.assertEqual(sum(r["requests"] for r in rows), 3)
        by_model = {r["model"]: r for r in rows}
        self.assertEqual(by_model["m1"]["requests"], 2)
        self.assertEqual(by_model["m1"]["tokens_in"], 30)
        self.assertEqual(by_model["m2"]["requests"], 1)
        self.assertEqual(by_model["m2"]["tokens_in"], 5)

    def test_summary_ignores_other_days(self):
        self.store.record_usage(_usage_row(hour=10, day=DAY))
        self.store.record_usage(_usage_row(hour=10, day=date(2026, 11, 27)))
        rows = self.store.usage_summary(date(2026, 11, 28), date(2026, 11, 28))
        self.assertEqual(sum(r["requests"] for r in rows), 1)


if __name__ == "__main__":
    unittest.main()
