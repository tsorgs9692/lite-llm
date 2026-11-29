"""Tests for the thin admin backend (server/admin_api.py).

Auth is exercised for real (FakeSupabase returns users for known
JWTs); provider validation is stubbed, because live validation
would hit the network.
"""
import json
import unittest
from unittest import mock

from .. import admin_api
from ..admin_api import AdminAPI
from ..crypto import encrypt_key
from ..render_sync import RenderSync
from ..store import StoreError
from .fakes import FakeSupabase, add_key_row, seeded_store
from .test_render_sync import BASE_ENV, FakeRenderTransport, SERVICE_ID

KEY = bytes.fromhex("11" * 32)
AUTH = {"Authorization": "Bearer admin-jwt"}


def _no_discover(provider, key, base_url=None):
    """Discovery stub for tests that don't exercise discovery:
    returns 'failed' without touching the network (the real
    implementation would GET the provider's models endpoint)."""
    return {"status": "failed", "models": [], "verified_at": None,
            "error": "discovery not run in this test"}


def _api(store=None, render_sync=None):
    store = store or seeded_store()
    return AdminAPI(store, FakeSupabase(), KEY, render_sync=render_sync,
                    discover=_no_discover,
                    probe=lambda provider, model, key: {"status": "working", "http_status": 200, "latency_ms": 1}), store


def _sync_api(transport, store=None):
    """AdminAPI wired to a REAL RenderSync over a fake transport."""
    sync = RenderSync("rnd-test-token", SERVICE_ID, _request=transport)
    return _api(store=store, render_sync=sync)


def _call(api, method, path, headers=None, body=None, query=None):
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    status, _headers, payload = api.dispatch(
        method, path, query or {}, headers or {}, raw
    )
    return status, json.loads(payload.decode("utf-8"))


class TestAdminAuth(unittest.TestCase):
    def test_no_token_401(self):
        api, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview")
        self.assertEqual(status, 401)

    def test_bad_token_401(self):
        api, _ = _api()
        status, _ = _call(api, "GET", "/api/admin/overview",
                          headers={"Authorization": "Bearer nope"})
        self.assertEqual(status, 401)

    def test_valid_login_but_not_admin_403(self):
        api, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview",
                             headers={"Authorization": "Bearer user-jwt"})
        self.assertEqual(status, 403)
        self.assertIn("not the gateway admin", body["error"]["message"])

    def test_no_admins_configured_403(self):
        store = seeded_store()
        store.admins.clear()
        api, _ = _api(store=store)
        status, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(status, 403)
        self.assertIn("no admin configured", body["error"]["message"])

    def test_admin_passes(self):
        api, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertIn("requests_today", body)


class TestAdminKeys(unittest.TestCase):
    def test_overview_shape_matches_panel(self):
        api, store = _api()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        status, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(status, 200)
        key = body["keys"][0]
        for field in ("id", "provider", "label", "key_last4", "status",
                      "is_active", "daily_used", "daily_limit", "last_error"):
            self.assertIn(field, key)
        self.assertEqual(body["combos"][0]["name"], "chat")

    def test_add_key_validates_encrypts_and_registers(self):
        api, store = _api()
        with mock.patch.object(
            admin_api, "validate_key",
            return_value=type("R", (), {"ok": True, "message": "ok", "daily_limit": 50})(),
        ):
            status, body = _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
                "provider": "openrouter", "label": "Friend 1",
                "key": "sk-or-test-key-abcdef",
            })
        self.assertEqual(status, 201)
        self.assertNotIn("key", body)  # plaintext never returned
        self.assertNotIn("encrypted_key", body)
        self.assertEqual(body["provider"], "openrouter")
        self.assertEqual(body["key_last4"], "cdef")
        row = store.get_key(body["id"])
        self.assertNotEqual(row["encrypted_key"], b"sk-or-test-key-abcdef")
        # No registration step any more: the router resolves the
        # store row at request time, so the key is live immediately.

    def test_add_key_rejected_when_invalid(self):
        api, _ = _api()
        with mock.patch.object(
            admin_api, "validate_key",
            return_value=type("R", (), {"ok": False, "message": "provider rejected the key (HTTP 401)", "daily_limit": None})(),
        ):
            status, body = _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
                "provider": "openrouter", "label": "Bad", "key": "sk-or-bad",
            })
        self.assertEqual(status, 400)
        self.assertIn("validation failed", body["error"]["message"])

    def test_add_key_custom_must_use_provider_form(self):
        api, _ = _api()
        status, body = _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
            "provider": "custom", "label": "X", "key": "k",
        })
        self.assertEqual(status, 400)

    def test_add_provider(self):
        api, store = _api()
        with mock.patch.object(
            admin_api, "validate_key",
            return_value=type("R", (), {"ok": True, "message": "ok", "daily_limit": None})(),
        ):
            status, body = _call(api, "POST", "/api/admin/providers", headers=AUTH, body={
                "name": "My Llama", "base_url": "https://llama.example.com/v1",
                "model": "llama-3-70b", "key": "secret-key",
            })
        self.assertEqual(status, 201)
        row = store.get_key(body["id"])
        self.assertEqual(row["meta"]["base_url"], "https://llama.example.com/v1")
        self.assertEqual(row["model"], "llama-3-70b")

    def test_add_provider_rejects_bad_base_url(self):
        api, _ = _api()
        for bad in ("http://x.example.com/v1", "https://x.example.com/api"):
            status, _ = _call(api, "POST", "/api/admin/providers", headers=AUTH, body={
                "name": "X", "base_url": bad, "model": "m", "key": "k",
            })
            self.assertEqual(status, 400)

    def test_test_key(self):
        api, store = _api()
        row = store.insert_key({
            "provider": "openrouter", "label": "T",
            "encrypted_key": encrypt_key("sk-or-real", KEY), "key_last4": "real",
            "priority": 1, "is_active": True, "status": "active",
            "daily_limit": 50, "model": "m", "litellm_deployment": "or-x",
            "meta": {},
        })
        with mock.patch.object(
            admin_api, "validate_key",
            return_value=type("R", (), {"ok": True, "message": "key is valid", "daily_limit": 50})(),
        ):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/test",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_status"], "active")

    def test_toggle_clears_locks_on_enable(self):
        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        store.upsert_lock({
            "provider": "openrouter", "model": "m", "provider_key_id": row["id"],
            "locked_until": "2999-01-01T00:00:00+00:00", "backoff_level": 3,
            "reason": "test",
        })
        status, _ = _call(api, "POST", f"/api/admin/keys/{row['id']}/toggle",
                          headers=AUTH, body={"is_active": False})
        self.assertEqual(status, 200)
        self.assertEqual(store.get_key(row["id"])["status"], "disabled")
        status, _ = _call(api, "POST", f"/api/admin/keys/{row['id']}/toggle",
                          headers=AUTH, body={"is_active": True})
        self.assertEqual(status, 200)
        self.assertEqual(store.list_locks(), [])

    def test_delete_key(self):
        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        status, body = _call(api, "DELETE", f"/api/admin/keys/{row['id']}", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertTrue(body["deleted"])
        self.assertIsNone(store.get_key(row["id"]))


class TestAdminCombosSettings(unittest.TestCase):
    def test_diagnostics_counts_attempts_and_keeps_payload_bounded(self):
        api, store = _api()
        for code, kind in ((429, "daily_cap"), (200, None)):
            store.record_usage({"provider": "openrouter", "model": "m",
                                "status_code": code, "error_type": kind,
                                "request_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                                "duration_ms": 42,
                                "prompt_tokens": 2, "completion_tokens": 3})
        status, body = _call(api, "GET", "/api/admin/diagnostics", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual((body["successful"], body["failed"]), (1, 1))
        self.assertEqual(body["errors"], {"daily_cap": 1})
        self.assertEqual(len(body["fallback_traces"][0]["steps"]), 2)
        self.assertEqual(body["attempts"][0]["duration_ms"], 42)
        self.assertNotIn("encrypted_key", json.dumps(body))

    def test_deferred_combo_strategy_cannot_be_saved(self):
        api, store = _api()
        for strategy in ("smart", "fusion"):
            status, body = _call(api, "POST", "/api/admin/combos", headers=AUTH, body={
                "name": "broken", "steps": ["openrouter/m"], "strategy": strategy,
            })
            self.assertEqual(status, 400)
            self.assertIn("unsupported strategy", str(body))
            self.assertIsNone(store.get_combo("broken"))

    def test_combo_name_must_not_contain_slash(self):
        api, _ = _api()
        status, _ = _call(api, "POST", "/api/admin/combos", headers=AUTH, body={
            "name": "bad/name", "steps": ["openrouter/m"], "strategy": "fallback",
        })
        self.assertEqual(status, 400)

    def test_combo_upsert_and_delete(self):
        api, store = _api()
        status, body = _call(api, "POST", "/api/admin/combos", headers=AUTH, body={
            "name": "cheap", "steps": ["nvidia_nim/m"], "strategy": "round-robin",
        })
        self.assertEqual(status, 200)
        self.assertEqual(store.get_combo("cheap")["strategy"], "round-robin")
        status, body = _call(api, "DELETE", "/api/admin/combos/cheap", headers=AUTH)
        self.assertTrue(body["deleted"])

    def test_paid_fallback_toggle(self):
        api, store = _api()
        status, body = _call(api, "POST", "/api/admin/settings", headers=AUTH,
                             body={"paid_fallback_enabled": {"grok": True}})
        self.assertEqual(status, 200)
        self.assertTrue(store.get_setting("paid_fallback_enabled")["grok"])

    def test_clear_locks(self):
        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        store.upsert_lock({
            "provider": "openrouter", "model": "m", "provider_key_id": row["id"],
            "locked_until": "2999-01-01T00:00:00+00:00", "backoff_level": 1,
            "reason": "test",
        })
        status, body = _call(api, "POST", "/api/admin/clear-locks",
                             headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["cleared"], 1)

    def test_usage_summary(self):
        from datetime import UTC, datetime

        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        # UTC day, like the router: local date.today() runs a day
        # ahead of UTC between 00:00–05:30 IST and counts the
        # wrong day.
        today = datetime.now(UTC).date().isoformat()
        store.record_usage({
            "created_at": today + "T10:00:00+00:00",
            "provider": "openrouter", "model": "m",
            "provider_key_id": row["id"], "endpoint": "/v1/chat/completions",
            "prompt_tokens": 10, "completion_tokens": 5, "cached_tokens": 0,
            "cost_usd": 0, "status_code": 200, "error_type": None,
            "estimated": False,
        })
        status, body = _call(api, "GET", "/api/admin/usage",
                             headers=AUTH, query={"period": ["today"]})
        self.assertEqual(status, 200)
        self.assertEqual(body["totals"]["requests"], 1)
        self.assertEqual(body["by_provider"]["openrouter"]["requests"], 1)


class TestAdminProvidersLocks(unittest.TestCase):
    def test_providers_lists_seeded_providers(self):
        api, store = _api()
        store.upsert_provider({
            "id": "openrouter", "display_name": "OpenRouter",
            "base_url": "https://openrouter.ai/api/v1", "auth_header": "bearer",
            "default_model": "nvidia/nemotron-3-ultra-550b-a55b:free",
            "litellm_prefix": "openrouter/", "daily_limit": 50,
            "reset_clock": "utc-midnight", "category": "freeTier",
            "is_active": True,
        })
        status, body = _call(api, "GET", "/api/admin/providers", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["providers"]), 1)
        self.assertEqual(body["providers"][0]["default_model"],
                         "nvidia/nemotron-3-ultra-550b-a55b:free")
        self.assertEqual(body["providers"][0]["category"], "freeTier")

    def test_locks_lists_active_locks(self):
        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        store.upsert_lock({
            "provider": "openrouter", "model": "m", "provider_key_id": row["id"],
            "locked_until": "2999-01-01T00:00:00+00:00", "backoff_level": 2,
            "reason": "429 rate limit",
        })
        status, body = _call(api, "GET", "/api/admin/locks", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["locks"]), 1)
        self.assertEqual(body["locks"][0]["reason"], "429 rate limit")

    def test_providers_and_locks_require_admin(self):
        api, _ = _api()
        for path in ("/api/admin/providers", "/api/admin/locks"):
            status, _ = _call(api, "GET", path)
            self.assertEqual(status, 401)


class TestAdminDatabase(unittest.TestCase):
    def test_database_lists_all_eight_real_tables(self):
        api, store = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        status, body = _call(api, "GET", "/api/admin/database", headers=AUTH)
        self.assertEqual(status, 200)
        names = [t["name"] for t in body["tables"]]
        self.assertEqual(names, [
            "provider_keys", "model_locks", "usage_history", "usage_ledger",
            "combos", "admin_settings", "providers", "admins",
        ])
        self.assertNotIn("gw_models", names)
        self.assertNotIn("gw_api_keys", names)
        by_name = {t["name"]: t for t in body["tables"]}
        self.assertEqual(by_name["provider_keys"]["count"], 1)
        self.assertEqual(by_name["combos"]["count"], 1)  # seeded 'chat'
        self.assertEqual(by_name["admins"]["count"], 1)
        for table in body["tables"]:
            self.assertIn("description", table)
            self.assertIn("columns", table)
            self.assertIn("rows", table)

    def test_database_never_exposes_encrypted_key(self):
        api, store = _api()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="m", priority=1)
        status, body = _call(api, "GET", "/api/admin/database", headers=AUTH)
        self.assertEqual(status, 200)
        keys_table = next(t for t in body["tables"] if t["name"] == "provider_keys")
        self.assertEqual(len(keys_table["rows"]), 1)
        row = keys_table["rows"][0]
        self.assertNotIn("encrypted_key", row)
        self.assertNotIn("encrypted_key", keys_table["columns"])
        self.assertIn("key_last4", row)

class TestRenderSyncWiring(unittest.TestCase):
    """Dashboard -> Render mirror, wired through AdminAPI.dispatch.

    The Supabase add/delete is the source of truth and must succeed
    even when the mirror fails; the response carries a render_sync
    dict the panel renders as a note/warning.
    """

    def _add(self, api, key="sk-or-friend-key-7777", provider="openrouter"):
        with mock.patch.object(
            admin_api, "validate_key",
            return_value=type("R", (), {"ok": True, "message": "ok", "daily_limit": 50})(),
        ):
            return _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
                "provider": provider, "label": "Friend", "key": key,
            })

    def test_add_key_mirrors_to_render_and_reports_it(self):
        transport = FakeRenderTransport(BASE_ENV)
        api, store = _sync_api(transport)
        status, body = self._add(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["render_sync"]["status"], "ok")
        self.assertEqual(body["render_sync"]["env_var"], "OPENROUTER_API_KEY_3")
        by_key = {v["key"]: v["value"] for v in transport.variables}
        self.assertEqual(by_key["OPENROUTER_API_KEY_3"], "sk-or-friend-key-7777")
        # The full-list PUT kept every pre-existing var.
        self.assertEqual(by_key["LITELLM_MASTER_KEY"], "master-value")

    def test_add_key_still_succeeds_when_render_is_down(self):
        transport = FakeRenderTransport(BASE_ENV, fail_on="PUT")
        api, store = _sync_api(transport)
        status, body = self._add(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["render_sync"]["status"], "failed")
        # The key itself is stored and live from Supabase.
        self.assertIsNotNone(store.get_key(body["id"]))

    def test_add_key_reports_disabled_when_no_mirror_configured(self):
        api, _ = _api()  # render_sync=None
        status, body = self._add(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["render_sync"]["status"], "disabled")
        self.assertIn("RENDER_API_KEY", body["render_sync"]["message"])

    def test_delete_key_removes_matching_render_var(self):
        env = BASE_ENV + [{"key": "NVIDIA_API_KEY", "value": "nvapi-del-me"}]
        transport = FakeRenderTransport(env)
        api, store = _sync_api(transport)
        row = add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                          model="m", priority=1, plaintext="nvapi-del-me")
        status, body = _call(api, "DELETE", f"/api/admin/keys/{row['id']}", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(body["render_sync"]["status"], "ok")
        self.assertEqual(body["render_sync"]["env_var"], "NVIDIA_API_KEY")
        self.assertNotIn("NVIDIA_API_KEY", {v["key"] for v in transport.variables})
        self.assertIn("LITELLM_MASTER_KEY", {v["key"] for v in transport.variables})

    def test_delete_key_keeps_render_var_when_value_differs(self):
        env = BASE_ENV + [{"key": "NVIDIA_API_KEY", "value": "nvapi-someone-else"}]
        transport = FakeRenderTransport(env)
        api, store = _sync_api(transport)
        row = add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                          model="m", priority=1, plaintext="nvapi-del-me")
        status, body = _call(api, "DELETE", f"/api/admin/keys/{row['id']}", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(body["render_sync"]["status"], "not_found")
        self.assertEqual(transport.puts(), [])
        by_key = {v["key"]: v["value"] for v in transport.variables}
        self.assertEqual(by_key["NVIDIA_API_KEY"], "nvapi-someone-else")

    def test_health_reports_render_sync_status(self):
        transport = FakeRenderTransport(BASE_ENV)
        api, _ = _sync_api(transport)
        status, body = _call(api, "GET", "/api/admin/health", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(
            body["render_sync"], {"enabled": True, "service_id": SERVICE_ID}
        )
        api, _ = _api()  # no mirror configured
        _, body = _call(api, "GET", "/api/admin/health", headers=AUTH)
        self.assertEqual(
            body["render_sync"], {"enabled": False, "service_id": None}
        )

    def test_overview_reports_render_sync_status(self):
        transport = FakeRenderTransport(BASE_ENV)
        api, _ = _sync_api(transport)
        _, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(body["render_sync"]["enabled"], True)


class TestDiscoveryAndTestDot(unittest.TestCase):
    """Per-key free-model discovery + the test-status dot.

    Discovery is injected (no network): AdminAPI takes a
    ``discover`` callable, like render_sync. The plaintext key
    must never appear in any response.
    """

    def _api_with_discover(self, discover, store=None):
        store = store or seeded_store()
        api = AdminAPI(store, FakeSupabase(), KEY, discover=discover,
                       probe=lambda provider, model, key: {"status": "working", "http_status": 200})
        return api, store

    @staticmethod
    def _ok_discover(provider, key, base_url=None):
        return {
            "status": "verified",
            "models": ["meta/llama-3.1-8b-instruct:free"],
            "verified_at": "2026-11-28T00:00:00+00:00",
            "error": None,
        }

    def _ok_result(self):
        return type("R", (), {"ok": True, "message": "key is valid", "daily_limit": 50})()

    def test_add_probes_one_and_followup_probes_next_three(self):
        candidates = [f"vendor/model-{n}:free" for n in range(5)]
        api, store = self._api_with_discover(
            lambda provider, key, base_url=None: {
                "status": "verified", "models": candidates,
                "verified_at": "2026-11-29T00:00:00+00:00", "error": None,
            }
        )
        status, body = self._add_key(api)
        self.assertEqual(status, 201)
        self.assertEqual(len(body["probe"]["tested"]), 1)
        self.assertNotIn("sk-or-very-secret", json.dumps(body))
        status, followed = _call(api, "POST", f"/api/admin/keys/{body['id']}/probe", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertEqual(len(followed["probe"]["tested"]), 3)
        self.assertEqual(len(store.get_key(body["id"])["meta"]["model_probes"]), 4)

    def test_probe_retries_failed_configured_default_before_new_models(self):
        default = "nvidia/nemotron-3-ultra-550b-a55b:free"
        candidates = [f"vendor/model-{n}:free" for n in range(5)]
        store = seeded_store()
        row = store.insert_key({
            "provider": "openrouter", "label": "Owner key",
            "encrypted_key": encrypt_key("sk-or-test-key", KEY),
            "key_last4": "test", "priority": 1, "is_active": True,
            "status": "active", "daily_limit": 50, "daily_used": 0,
            "model": default, "litellm_deployment": "or-owner",
            "discovered_models": candidates,
            "meta": {"model_probes": {default: {"status": "failed"}}},
        })
        probed = []
        api = AdminAPI(
            store, FakeSupabase(), KEY, discover=_no_discover,
            probe=lambda provider, model, key: (
                probed.append(model) or {"status": "working", "http_status": 200}
            ),
        )

        status, body = _call(
            api, "POST", f"/api/admin/keys/{row['id']}/probe", headers=AUTH
        )

        self.assertEqual(status, 200)
        self.assertEqual(probed[0], default)
        self.assertEqual(body["probe"]["tested"][0]["model"], default)

    def _add_key(self, api, key="sk-or-very-secret-key-1234"):
        with mock.patch.object(admin_api, "validate_key", return_value=self._ok_result()):
            return _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
                "provider": "openrouter", "label": "Friend 1", "key": key,
            })

    def test_add_key_attaches_discovered_models(self):
        api, store = self._api_with_discover(self._ok_discover)
        status, body = self._add_key(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["discovery"]["status"], "verified")
        self.assertEqual(body["discovery"]["models"],
                         ["meta/llama-3.1-8b-instruct:free"])
        row = store.get_key(body["id"])
        self.assertEqual(row["discovered_models"],
                         ["meta/llama-3.1-8b-instruct:free"])
        self.assertEqual(row["models_status"], "verified")
        self.assertNotIn("sk-or-very-secret-key-1234", json.dumps(body))

    def test_add_key_still_succeeds_when_discovery_crashes(self):
        def boom(provider, key, base_url=None):
            raise RuntimeError("provider exploded")
        api, store = self._api_with_discover(boom)
        status, body = self._add_key(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["discovery"]["status"], "failed")
        self.assertIsNotNone(store.get_key(body["id"]))

    def test_add_key_still_succeeds_when_migration_004_not_run(self):
        # Simulate Supabase before 004: update_key raises StoreError
        # for any patch carrying the new columns.
        api, store = self._api_with_discover(self._ok_discover)
        real_update = store.update_key
        new_cols = {"discovered_models", "models_verified_at",
                    "models_status", "models_error", "last_tested_at"}
        def pre_004_update(key_id, patch):
            if new_cols & set(patch):
                raise StoreError("column does not exist")
            return real_update(key_id, patch)
        with mock.patch.object(store, "update_key", side_effect=pre_004_update):
            status, body = self._add_key(api)
        self.assertEqual(status, 201)
        self.assertEqual(body["discovery"]["status"], "verified")
        self.assertFalse(body["discovery"]["saved"])
        self.assertIn("004_gateway.sql", body["discovery"]["save_error"])

    def _stored_key(self, store):
        return store.insert_key({
            "provider": "openrouter", "label": "T",
            "encrypted_key": encrypt_key("sk-or-real-key", KEY),
            "key_last4": "real", "priority": 1, "is_active": True,
            "status": "active", "daily_limit": 50,
            "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
            "litellm_deployment": "or-x", "meta": {},
        })

    def test_verify_refreshes_models(self):
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        with mock.patch.object(admin_api, "validate_key", return_value=self._ok_result()):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/verify",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["models_status"], "verified")
        self.assertEqual(body["discovered_models"],
                         ["meta/llama-3.1-8b-instruct:free"])
        self.assertEqual(body["test_status"], "active")

    def test_verify_with_invalid_key_marks_models_failed(self):
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        bad = type("R", (), {"ok": False, "message": "provider rejected the key (HTTP 401)", "daily_limit": None})()
        with mock.patch.object(admin_api, "validate_key", return_value=bad):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/verify",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_status"], "unavailable")
        self.assertEqual(body["models_status"], "failed")
        self.assertEqual(store.get_key(row["id"])["models_status"], "failed")

    def test_test_key_success_sets_green_dot_fields(self):
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        with mock.patch.object(admin_api, "validate_key", return_value=self._ok_result()):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/test",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_status"], "active")
        self.assertIsNotNone(body["last_tested_at"])
        # Persists across a reload: a fresh GET shows the same dot.
        status, keys = _call(api, "GET", "/api/admin/keys", headers=AUTH)
        view = [k for k in keys["keys"] if k["id"] == row["id"]][0]
        self.assertEqual(view["test_status"], "active")
        self.assertEqual(view["last_tested_at"], body["last_tested_at"])

    def test_test_key_failure_sets_red_dot_fields(self):
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        bad = type("R", (), {"ok": False, "message": "provider rejected the key (HTTP 401)", "daily_limit": None})()
        with mock.patch.object(admin_api, "validate_key", return_value=bad):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/test",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_status"], "unavailable")
        self.assertIn("401", body["message"])
        view = store.get_key(row["id"])
        self.assertEqual(view["test_status"], "unavailable")
        self.assertIn("401", view["last_error"])
        self.assertIsNotNone(view["last_tested_at"])

    def test_never_tested_key_shows_unknown(self):
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        status, keys = _call(api, "GET", "/api/admin/keys", headers=AUTH)
        view = [k for k in keys["keys"] if k["id"] == row["id"]][0]
        self.assertEqual(view["test_status"], "unknown")
        self.assertIsNone(view["last_tested_at"])

    def test_test_key_survives_missing_migration_004(self):
        # Pre-004 store: last_tested_at / models columns raise.
        # The dot (test_status + last_error, pre-004 columns) must
        # still persist; only the timestamp is lost.
        api, store = self._api_with_discover(self._ok_discover)
        row = self._stored_key(store)
        real_update = store.update_key
        new_cols = {"discovered_models", "models_verified_at",
                    "models_status", "models_error", "last_tested_at"}
        def pre_004_update(key_id, patch):
            if new_cols & set(patch):
                raise StoreError("column does not exist")
            return real_update(key_id, patch)
        with mock.patch.object(store, "update_key", side_effect=pre_004_update), \
             mock.patch.object(admin_api, "validate_key", return_value=self._ok_result()):
            status, body = _call(api, "POST", f"/api/admin/keys/{row['id']}/test",
                                 headers=AUTH, body={})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_status"], "active")
        self.assertEqual(store.get_key(row["id"])["test_status"], "active")

    def test_central_key_models_endpoint_order(self):
        api, store = self._api_with_discover(self._ok_discover)
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                    model="meta/llama-3.2-90b-vision-instruct", priority=1)
        add_key_row(store, provider="gemini", deployment="gemini",
                    model="gemini-2.5-flash", priority=1)
        status, body = _call(api, "GET", "/api/admin/central-key-models", headers=AUTH)
        self.assertEqual(status, 200)
        ids = [m["id"] for m in body["models"]]
        self.assertEqual(ids[:4], [
            "chat",
            "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
            "nvidia_nim/meta/llama-3.2-90b-vision-instruct",
            "gemini/gemini-2.5-flash",
        ])
        self.assertEqual(body["default_combo"], "chat")


if __name__ == "__main__":
    unittest.main()
