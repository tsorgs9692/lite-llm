"""Tests for dashboard-generated central keys (migration 003).

Covers the brief's five cases plus the research-driven additions:
(a) master key still authenticates, (b) a generated central key
authenticates, (c) a revoked key is rejected, (d) a wrong key is
rejected, (e) generate returns the key once and list never returns
it — plus expiry, the missing-table 503 hint, and HTTP-level
auth on /v1/models for a generated key.
"""
import json
import os
import re
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from .. import crypto
from ..config import Config
from ..gateway import Gateway, make_server
from ..store import MemoryStore, StoreError
from .fakes import FakeSupabase, seeded_store

KEY = bytes.fromhex("11" * 32)
MASTER = "test-master-key-0123456789abcdef"
AUTH = {"Authorization": "Bearer admin-jwt"}


def _admin(store=None):
    from ..admin_api import AdminAPI

    return AdminAPI(store or seeded_store(), FakeSupabase(), KEY)


def _call(api, method, path, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    status, _h, payload = api.dispatch(method, path, {}, dict(AUTH), raw)
    return status, json.loads(payload)


def _insert_generated_key(store, name="Test key", revoked=False, expires=None):
    """Insert a central key row the way the admin API does, and
    return (row, full_key)."""
    full = "sk-gw-" + __import__("secrets").token_urlsafe(31)
    row = store.insert_central_key(
        {
            "name": name,
            "key_hash": crypto.sha256_hex(full),
            "key_last4": crypto.key_last4(full),
            "created_by": "admin-1",
            "expires_at": expires,
        }
    )
    if revoked:
        row = store.update_central_key(
            row["id"], {"revoked_at": "2026-11-28T00:00:00+00:00"}
        )
    return row, full


def _gateway(store=None):
    with mock.patch.dict(
        os.environ,
        {"ENCRYPTION_KEY": "11" * 32, "LITELLM_MASTER_KEY": MASTER},
        clear=False,
    ):
        config = Config(require_secrets=False)
    return Gateway(config, store or MemoryStore())


class TestGatewayCentralKeyAuth(unittest.TestCase):
    def test_master_key_still_authenticates(self):
        gw = _gateway()
        self.assertTrue(gw._client_key_valid(MASTER))

    def test_generated_central_key_authenticates(self):
        store = MemoryStore()
        row, full = _insert_generated_key(store)
        gw = _gateway(store)
        self.assertTrue(gw._client_key_valid(full))
        # Successful auth stamps last_used_at + use_count.
        touched = store.get_central_key(row["id"])
        self.assertIsNotNone(touched["last_used_at"])
        self.assertEqual(touched["use_count"], 1)

    def test_revoked_key_is_rejected(self):
        store = MemoryStore()
        _row, full = _insert_generated_key(store, revoked=True)
        gw = _gateway(store)
        self.assertFalse(gw._client_key_valid(full))

    def test_expired_key_is_rejected(self):
        store = MemoryStore()
        _row, full = _insert_generated_key(
            store, expires="2020-01-01T00:00:00+00:00"
        )
        gw = _gateway(store)
        self.assertFalse(gw._client_key_valid(full))

    def test_wrong_key_is_rejected(self):
        store = MemoryStore()
        _insert_generated_key(store)
        gw = _gateway(store)
        self.assertFalse(gw._client_key_valid("sk-gw-" + "x" * 42))
        self.assertFalse(gw._client_key_valid("not-a-key"))
        self.assertFalse(gw._client_key_valid(""))

    def test_missing_table_rejects_without_crashing(self):
        class MissingTableStore(MemoryStore):
            def find_central_key_by_hash(self, key_hash):
                raise StoreError(
                    'PGRST205: Could not find the table "public.central_keys"'
                )

        gw = _gateway(MissingTableStore())
        self.assertFalse(gw._client_key_valid("sk-gw-" + "y" * 42))
        # Master key still works even when the table is missing.
        self.assertTrue(gw._client_key_valid(MASTER))


class TestAdminCentralKeys(unittest.TestCase):
    def test_generate_returns_key_once_and_stores_hash_only(self):
        api = _admin()
        status, body = _call(api, "POST", "/api/admin/central-keys", {"name": "AntiGravity"})
        self.assertEqual(status, 201)
        full = body["key"]
        self.assertTrue(full.startswith("sk-gw-"))
        self.assertEqual(len(full), 48)
        self.assertEqual(body["name"], "AntiGravity")
        self.assertEqual(body["key_last4"], full[-4:])
        self.assertEqual(body["status"], "active")
        self.assertEqual(body["use_count"], 0)
        # The store holds the hash, never the plaintext.
        row = api.store.get_central_key(body["id"])
        self.assertEqual(row["key_hash"], crypto.sha256_hex(full))
        self.assertNotIn(full, json.dumps(row))

    def test_list_never_returns_key_or_hash(self):
        api = _admin()
        _call(api, "POST", "/api/admin/central-keys", {"name": "Phone"})
        status, body = _call(api, "GET", "/api/admin/central-keys")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["central_keys"]), 1)
        view = body["central_keys"][0]
        self.assertNotIn("key", view)
        self.assertNotIn("key_hash", view)
        self.assertEqual(view["name"], "Phone")
        self.assertEqual(view["status"], "active")

    def test_revoke_then_gateway_rejects(self):
        store = seeded_store()
        api = _admin(store)
        _status, body = _call(api, "POST", "/api/admin/central-keys", {"name": "Temp"})
        key_id, full = body["id"], body["key"]
        gw = _gateway(store)
        self.assertTrue(gw._client_key_valid(full))
        status, revoked = _call(
            api, "POST", f"/api/admin/central-keys/{key_id}/revoke"
        )
        self.assertEqual(status, 200)
        self.assertEqual(revoked["status"], "revoked")
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertFalse(gw._client_key_valid(full))
        # Revoking again is idempotent.
        status, _again = _call(
            api, "POST", f"/api/admin/central-keys/{key_id}/revoke"
        )
        self.assertEqual(status, 200)

    def test_revoke_unknown_id_404(self):
        api = _admin()
        status, body = _call(
            api, "POST", "/api/admin/central-keys/no-such-id/revoke"
        )
        self.assertEqual(status, 404)

    def test_generate_requires_name(self):
        api = _admin()
        status, _body = _call(api, "POST", "/api/admin/central-keys", {})
        self.assertEqual(status, 400)
        status, _body = _call(api, "POST", "/api/admin/central-keys", {"name": "   "})
        self.assertEqual(status, 400)

    def test_generate_rejects_bad_or_past_expiry(self):
        api = _admin()
        status, _b = _call(
            api, "POST", "/api/admin/central-keys",
            {"name": "x", "expires_at": "not-a-date"},
        )
        self.assertEqual(status, 400)
        status, _b = _call(
            api, "POST", "/api/admin/central-keys",
            {"name": "x", "expires_at": "2020-01-01T00:00:00+00:00"},
        )
        self.assertEqual(status, 400)

    def test_missing_table_returns_migration_hint(self):
        store = seeded_store()

        def _missing(*_a, **_kw):
            raise StoreError(
                'PGRST205: Could not find the table "public.central_keys"'
            )

        store.list_central_keys = _missing
        store.insert_central_key = _missing
        api = _admin(store)
        status, body = _call(api, "GET", "/api/admin/central-keys")
        self.assertEqual(status, 503)
        self.assertIn("003_gateway.sql", body["error"]["message"])
        status, body = _call(api, "POST", "/api/admin/central-keys", {"name": "x"})
        self.assertEqual(status, 503)
        self.assertIn("003_gateway.sql", body["error"]["message"])

    def test_unauthenticated_central_keys_401(self):
        api = _admin()
        status, _h, _b = api.dispatch(
            "GET", "/api/admin/central-keys", {}, {}, b""
        )
        self.assertEqual(status, 401)
        status, _h, _b = api.dispatch(
            "POST", "/api/admin/central-keys", {}, {}, b'{"name": "x"}'
        )
        self.assertEqual(status, 401)


def _request(port, method, path, headers=None, timeout=10):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method, headers=dict(headers or {})
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class TestGatewayHttpCentralKey(unittest.TestCase):
    """HTTP-level: a generated key authenticates on /v1/models."""

    @classmethod
    def setUpClass(cls):
        cls.store = MemoryStore()
        cls.row, cls.full = _insert_generated_key(cls.store, name="HTTP test")
        env = {
            "ENCRYPTION_KEY": "11" * 32,
            "LITELLM_MASTER_KEY": MASTER,
            "PORT": "0",
        }
        cls._patch = mock.patch.dict(os.environ, env, clear=False)
        cls._patch.start()
        config = Config(require_secrets=False)
        cls.gateway = Gateway(config, cls.store)
        cls.server = make_server(cls.gateway)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._patch.stop()

    def test_generated_key_authenticates_on_models(self):
        status, body = _request(
            self.port, "GET", "/v1/models",
            headers={"Authorization": f"Bearer {self.full}"},
        )
        self.assertEqual(status, 200)
        self.assertIn("data", json.loads(body))

    def test_wrong_key_rejected_on_models(self):
        status, _body = _request(
            self.port, "GET", "/v1/models",
            headers={"Authorization": "Bearer sk-gw-" + "z" * 42},
        )
        self.assertEqual(status, 401)

    def test_master_key_still_authenticates_on_models(self):
        status, _body = _request(
            self.port, "GET", "/v1/models",
            headers={"Authorization": f"Bearer {MASTER}"},
        )
        self.assertEqual(status, 200)

    def test_revoked_key_rejected_on_models(self):
        # A second key, revoked after creation.
        row, full = _insert_generated_key(self.store, name="Revoke me")
        self.store.update_central_key(
            row["id"], {"revoked_at": "2026-11-28T00:00:00+00:00"}
        )
        status, _body = _request(
            self.port, "GET", "/v1/models",
            headers={"Authorization": f"Bearer {full}"},
        )
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
