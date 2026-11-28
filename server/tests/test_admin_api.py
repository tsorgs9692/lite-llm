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
from .fakes import FakeLiteLLM, FakeSupabase, add_key_row, seeded_store

KEY = bytes.fromhex("11" * 32)
AUTH = {"Authorization": "Bearer admin-jwt"}


def _api(store=None, fake=None):
    store = store or seeded_store()
    fake = fake or FakeLiteLLM()
    return AdminAPI(store, FakeSupabase(), fake, KEY), store, fake


def _call(api, method, path, headers=None, body=None, query=None):
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    status, _headers, payload = api.dispatch(
        method, path, query or {}, headers or {}, raw
    )
    return status, json.loads(payload.decode("utf-8"))


class TestAdminAuth(unittest.TestCase):
    def test_no_token_401(self):
        api, _, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview")
        self.assertEqual(status, 401)

    def test_bad_token_401(self):
        api, _, _ = _api()
        status, _ = _call(api, "GET", "/api/admin/overview",
                          headers={"Authorization": "Bearer nope"})
        self.assertEqual(status, 401)

    def test_valid_login_but_not_admin_403(self):
        api, _, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview",
                             headers={"Authorization": "Bearer user-jwt"})
        self.assertEqual(status, 403)
        self.assertIn("not the gateway admin", body["error"]["message"])

    def test_no_admins_configured_403(self):
        store = seeded_store()
        store.admins.clear()
        api, _, _ = _api(store=store)
        status, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(status, 403)
        self.assertIn("no admin configured", body["error"]["message"])

    def test_admin_passes(self):
        api, _, _ = _api()
        status, body = _call(api, "GET", "/api/admin/overview", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertIn("requests_today", body)


class TestAdminKeys(unittest.TestCase):
    def test_overview_shape_matches_panel(self):
        api, store, _ = _api()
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
        api, store, fake = _api()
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
        self.assertEqual(len(fake.created_deployments), 1)
        self.assertTrue(fake.created_deployments[0]["deployment"].startswith("openrouter-"))
        self.assertEqual(
            fake.created_deployments[0]["model"],
            "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
        )

    def test_add_key_rejected_when_invalid(self):
        api, _, _ = _api()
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
        api, _, _ = _api()
        status, body = _call(api, "POST", "/api/admin/keys", headers=AUTH, body={
            "provider": "custom", "label": "X", "key": "k",
        })
        self.assertEqual(status, 400)

    def test_add_provider(self):
        api, store, fake = _api()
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
        self.assertEqual(fake.created_deployments[0]["model"], "openai/llama-3-70b")

    def test_add_provider_rejects_bad_base_url(self):
        api, _, _ = _api()
        for bad in ("http://x.example.com/v1", "https://x.example.com/api"):
            status, _ = _call(api, "POST", "/api/admin/providers", headers=AUTH, body={
                "name": "X", "base_url": bad, "model": "m", "key": "k",
            })
            self.assertEqual(status, 400)

    def test_test_key(self):
        api, store, _ = _api()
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
        api, store, _ = _api()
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
        api, store, _ = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        status, body = _call(api, "DELETE", f"/api/admin/keys/{row['id']}", headers=AUTH)
        self.assertEqual(status, 200)
        self.assertTrue(body["deleted"])
        self.assertIsNone(store.get_key(row["id"]))


class TestAdminCombosSettings(unittest.TestCase):
    def test_combo_name_must_not_contain_slash(self):
        api, _, _ = _api()
        status, _ = _call(api, "POST", "/api/admin/combos", headers=AUTH, body={
            "name": "bad/name", "steps": ["openrouter/m"], "strategy": "fallback",
        })
        self.assertEqual(status, 400)

    def test_combo_upsert_and_delete(self):
        api, store, _ = _api()
        status, body = _call(api, "POST", "/api/admin/combos", headers=AUTH, body={
            "name": "cheap", "steps": ["nvidia/m"], "strategy": "round-robin",
        })
        self.assertEqual(status, 200)
        self.assertEqual(store.get_combo("cheap")["strategy"], "round-robin")
        status, body = _call(api, "DELETE", "/api/admin/combos/cheap", headers=AUTH)
        self.assertTrue(body["deleted"])

    def test_paid_fallback_toggle(self):
        api, store, _ = _api()
        status, body = _call(api, "POST", "/api/admin/settings", headers=AUTH,
                             body={"paid_fallback_enabled": {"grok": True}})
        self.assertEqual(status, 200)
        self.assertTrue(store.get_setting("paid_fallback_enabled")["grok"])

    def test_clear_locks(self):
        api, store, _ = _api()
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
        from datetime import date as _date

        api, store, _ = _api()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model="m", priority=1)
        today = _date.today().isoformat()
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


if __name__ == "__main__":
    unittest.main()
