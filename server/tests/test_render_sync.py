"""Tests for the dashboard -> Render env-var mirror (server/render_sync.py).

The contract under test (see the module docstring):
  * GET-then-merge, FULL-list PUT only — a partial PUT once wiped
    LITELLM_MASTER_KEY, so the PUT body must always contain every
    pre-existing var plus the change.
  * Slot allocation: reuse a slot holding the same value, else the
    next free numbered slot, never overwrite when all 3 are full.
  * Best-effort: a Render failure never raises out of sync_add /
    sync_delete — the Supabase add/delete already succeeded.
  * Delete removes an env var ONLY when its value matches exactly.
  * No secret (key value or API token) ever appears in a returned
    message.
"""
import json
import unittest

from ..render_sync import PROVIDER_ENV_SLOTS, RenderSync, RenderSyncError

SERVICE_ID = "srv-test-service-id"
TOKEN = "rnd-test-token-value"

# A realistic pre-existing env list: base vars + two OpenRouter slots.
BASE_ENV = [
    {"key": "SUPABASE_URL", "value": "https://example.supabase.co"},
    {"key": "SUPABASE_ANON_KEY", "value": "anon-value"},
    {"key": "LITELLM_MASTER_KEY", "value": "master-value"},
    {"key": "ENCRYPTION_KEY", "value": "enc-value"},
    {"key": "OPENROUTER_API_KEY_1", "value": "sk-or-first-1111"},
    {"key": "OPENROUTER_API_KEY_2", "value": "sk-or-second-2222"},
]


class FakeRenderTransport:
    """In-memory stand-in for the Render env-vars API.

    GET returns the Render shape [{"envVar": {...}, "cursor"}] in
    pages of ``page_size`` (None = one page); every item on page N
    carries the cursor for page N+1, and a cursor past the last
    page returns [] — the real API's contract, which list_env()
    follows. PUT replaces the whole list (exactly what the real
    API does). fail_on="GET"/"PUT" raises RenderSyncError on that
    method. Every call is recorded in .calls as (method, path, body).
    """

    def __init__(self, variables=None, fail_on=None, page_size=None):
        self.variables = [dict(v) for v in (variables or [])]
        self.calls: list = []
        self.fail_on = fail_on
        self.page_size = page_size

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == self.fail_on:
            raise RenderSyncError(f"Render API {method} {path} -> HTTP 500")
        if method == "GET":
            import urllib.parse

            query = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
            cursor = (query.get("cursor") or [None])[0]
            size = self.page_size or len(self.variables) or 1
            if cursor is None:
                page_index = 0
            elif cursor.startswith("page-"):
                try:
                    page_index = int(cursor[5:]) - 1
                except ValueError:
                    return []
            else:
                return []
            start = page_index * size
            page = self.variables[start : start + size]
            next_cursor = f"page-{page_index + 2}"
            return [
                {"envVar": {"key": v["key"], "value": v["value"]}, "cursor": next_cursor}
                for v in page
            ]
        if method == "PUT":
            self.variables = [dict(v) for v in body]
            return None
        raise AssertionError(f"unexpected method {method}")

    def puts(self):
        return [c for c in self.calls if c[0] == "PUT"]


def _sync(transport, token=TOKEN):
    return RenderSync(
        token, SERVICE_ID, _request=transport,
    )


class TestSlotAllocation(unittest.TestCase):
    def test_reuses_slot_holding_same_value(self):
        name, reason = RenderSync.allocate_slot(
            "openrouter", "sk-or-first-1111", BASE_ENV
        )
        self.assertEqual((name, reason), ("OPENROUTER_API_KEY_1", "reused"))

    def test_uses_next_free_numbered_slot(self):
        name, reason = RenderSync.allocate_slot(
            "openrouter", "sk-or-third-3333", BASE_ENV
        )
        self.assertEqual((name, reason), ("OPENROUTER_API_KEY_3", "new"))

    def test_legacy_unnumbered_slot_is_slot_1(self):
        name, reason = RenderSync.allocate_slot("nvidia_nim", "nvapi-new", [])
        self.assertEqual((name, reason), ("NVIDIA_API_KEY", "new"))
        name, reason = RenderSync.allocate_slot("gemini", "AIza-new", [])
        self.assertEqual((name, reason), ("GEMINI_API_KEY", "new"))

    def test_all_slots_full_never_overwrites(self):
        full = [
            {"key": "OPENROUTER_API_KEY_1", "value": "a"},
            {"key": "OPENROUTER_API_KEY_2", "value": "b"},
            {"key": "OPENROUTER_API_KEY_3", "value": "c"},
        ]
        name, reason = RenderSync.allocate_slot("openrouter", "sk-or-new", full)
        self.assertEqual((name, reason), (None, "slots_full"))

    def test_unknown_provider_has_no_slot(self):
        name, reason = RenderSync.allocate_slot("custom", "some-key", [])
        self.assertEqual((name, reason), (None, "no_env_slot"))


class TestSyncAdd(unittest.TestCase):
    def test_put_is_full_merged_list_never_partial(self):
        """The regression that matters most: the PUT must contain
        EVERY pre-existing var (incl. LITELLM_MASTER_KEY) plus the
        new one — a partial PUT once wiped the master key."""
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport).sync_add("openrouter", "sk-or-third-3333")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["env_var"], "OPENROUTER_API_KEY_3")
        puts = transport.puts()
        self.assertEqual(len(puts), 1)
        sent = puts[0][2]
        sent_keys = {v["key"] for v in sent}
        self.assertEqual(
            sent_keys,
            {v["key"] for v in BASE_ENV} | {"OPENROUTER_API_KEY_3"},
            "PUT must carry the full merged list, not just the change",
        )
        self.assertEqual(len(sent), len(BASE_ENV) + 1)
        by_key = {v["key"]: v["value"] for v in sent}
        self.assertEqual(by_key["LITELLM_MASTER_KEY"], "master-value")
        self.assertEqual(by_key["OPENROUTER_API_KEY_1"], "sk-or-first-1111")
        self.assertEqual(by_key["OPENROUTER_API_KEY_3"], "sk-or-third-3333")

    def test_reuse_does_not_duplicate_the_var(self):
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport).sync_add("openrouter", "sk-or-first-1111")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["env_var"], "OPENROUTER_API_KEY_1")
        sent = transport.puts()[0][2]
        self.assertEqual(len(sent), len(BASE_ENV))
        self.assertEqual(
            [v["key"] for v in sent].count("OPENROUTER_API_KEY_1"), 1
        )

    def test_slots_full_reports_without_any_put(self):
        full = [
            {"key": f"OPENROUTER_API_KEY_{i}", "value": f"v{i}"}
            for i in (1, 2, 3)
        ]
        transport = FakeRenderTransport(full)
        result = _sync(transport).sync_add("openrouter", "sk-or-fourth")
        self.assertEqual(result["status"], "slots_full")
        self.assertIsNone(result["env_var"])
        self.assertEqual(transport.puts(), [])
        self.assertIn("slots", result["message"].lower())

    def test_render_get_failure_returns_failed_not_raise(self):
        transport = FakeRenderTransport(BASE_ENV, fail_on="GET")
        result = _sync(transport).sync_add("gemini", "AIza-new-key")
        self.assertEqual(result["status"], "failed")
        self.assertIn("Render sync failed", result["message"])

    def test_render_put_failure_returns_failed_not_raise(self):
        transport = FakeRenderTransport(BASE_ENV, fail_on="PUT")
        result = _sync(transport).sync_add("gemini", "AIza-new-key")
        self.assertEqual(result["status"], "failed")

    def test_disabled_without_token_never_calls_render(self):
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport, token="").sync_add("openrouter", "sk-or-x")
        self.assertEqual(result["status"], "disabled")
        self.assertEqual(transport.calls, [])
        self.assertIn("RENDER_API_KEY", result["message"])

    def test_custom_provider_is_skipped(self):
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport).sync_add("custom", "some-key")
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(transport.calls, [])


class TestListEnvPagination(unittest.TestCase):
    def test_follows_cursors_to_the_last_page(self):
        """The regression that matters: list_env() must return the
        WHOLE list even when Render paginates it — a partial list
        fed into the merged PUT would silently drop vars (the
        LITELLM_MASTER_KEY wipe)."""
        env = BASE_ENV + [
            {"key": "EXTRA_A", "value": "a"},
            {"key": "EXTRA_B", "value": "b"},
            {"key": "EXTRA_C", "value": "c"},
        ]
        transport = FakeRenderTransport(env, page_size=2)
        sync = _sync(transport)
        self.assertEqual(
            [v["key"] for v in sync.list_env()],
            [v["key"] for v in env],
        )
        # And a sync_add built on it PUTs every var, not one page.
        result = sync.sync_add("openrouter", "sk-or-third-3333")
        self.assertEqual(result["status"], "ok")
        sent = transport.puts()[0][2]
        self.assertEqual(
            {v["key"] for v in sent},
            {v["key"] for v in env} | {"OPENROUTER_API_KEY_3"},
        )

    def test_repeated_page_never_duplicates_vars(self):
        """A cursor that loops back to a page already seen must
        not duplicate vars into the merged PUT."""

        class LoopingTransport(FakeRenderTransport):
            def __call__(self, method, path, body=None):
                if method == "GET":
                    self.calls.append((method, path, body))
                    return [
                        {"envVar": {"key": v["key"], "value": v["value"]},
                         "cursor": "loop"}
                        for v in self.variables
                    ]
                return super().__call__(method, path, body)

        transport = LoopingTransport(BASE_ENV)
        self.assertEqual(
            [v["key"] for v in _sync(transport).list_env()],
            [v["key"] for v in BASE_ENV],
        )


class TestSyncDelete(unittest.TestCase):
    def test_removes_only_the_matching_var(self):
        env = BASE_ENV + [{"key": "NVIDIA_API_KEY", "value": "nvapi-del-me"}]
        transport = FakeRenderTransport(env)
        result = _sync(transport).sync_delete("nvidia_nim", "nvapi-del-me")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["env_var"], "NVIDIA_API_KEY")
        sent = transport.puts()[0][2]
        sent_keys = {v["key"] for v in sent}
        self.assertNotIn("NVIDIA_API_KEY", sent_keys)
        # Everything else survives the full-list PUT.
        self.assertEqual(sent_keys, {v["key"] for v in BASE_ENV})

    def test_value_mismatch_never_removes(self):
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport).sync_delete(
            "openrouter", "sk-or-some-other-value"
        )
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(transport.puts(), [])
        self.assertIn("OPENROUTER_API_KEY_1", {v["key"] for v in transport.variables})

    def test_not_found_when_never_synced(self):
        transport = FakeRenderTransport(BASE_ENV)
        result = _sync(transport).sync_delete("gemini", "AIza-never-there")
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(transport.puts(), [])

    def test_delete_failure_returns_failed_not_raise(self):
        transport = FakeRenderTransport(BASE_ENV, fail_on="GET")
        result = _sync(transport).sync_delete("openrouter", "sk-or-first-1111")
        self.assertEqual(result["status"], "failed")


class TestNoSecretsLeak(unittest.TestCase):
    def test_messages_never_contain_key_or_token(self):
        transport = FakeRenderTransport(BASE_ENV, fail_on="PUT")
        sync = _sync(transport)
        results = [
            sync.sync_add("openrouter", "sk-or-super-secret-9999"),
            sync.sync_delete("openrouter", "sk-or-super-secret-9999"),
            sync.sync_add("custom", "sk-or-super-secret-9999"),
        ]
        blob = json.dumps(results)
        self.assertNotIn("sk-or-super-secret-9999", blob)
        self.assertNotIn(TOKEN, blob)

    def test_status_has_no_secrets(self):
        sync = _sync(FakeRenderTransport(BASE_ENV))
        self.assertEqual(
            sync.status(), {"enabled": True, "service_id": SERVICE_ID}
        )
        self.assertNotIn(TOKEN, json.dumps(sync.status()))

    def test_slots_known(self):
        self.assertEqual(
            PROVIDER_ENV_SLOTS["openrouter"],
            ["OPENROUTER_API_KEY_1", "OPENROUTER_API_KEY_2", "OPENROUTER_API_KEY_3"],
        )
        self.assertEqual(PROVIDER_ENV_SLOTS["nvidia_nim"][0], "NVIDIA_API_KEY")
        self.assertEqual(PROVIDER_ENV_SLOTS["gemini"][0], "GEMINI_API_KEY")


if __name__ == "__main__":
    unittest.main()
