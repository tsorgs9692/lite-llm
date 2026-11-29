"""Guest credentials must never route, list, or mutate another pool."""
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from unittest import mock

from .. import crypto
from ..admin_api import AdminAPI, GuestAPI
from ..config import Config
from ..gateway import Gateway, make_server
from ..guest_store import GuestStore, OwnerStore
from ..router import Router
from ..store import MemoryStore, StoreError
from .fakes import FakeSupabase, FakeUpstream, TEST_ENCRYPTION_KEY, add_key_row, seeded_store

AUTH = {"Authorization": "Bearer admin-jwt"}
GUEST_AUTH = {"Authorization": "Bearer user-jwt"}


def call(api, method, path, headers, body=None):
    raw = json.dumps(body).encode() if body is not None else b""
    status, _, payload = api.dispatch(method, path, {}, headers, raw)
    return status, json.loads(payload)


class TestGuestIsolation(unittest.TestCase):
    def setUp(self):
        self.store = seeded_store()
        self.store.insert_guest({"user_id": "other-user-id", "email": "friend@example.com",
                                 "created_by": "admin-user-id", "is_active": True})
        self.owner_key = add_key_row(self.store, provider="openrouter", deployment="owner",
                                     model="m:free", priority=1)
        self.friend_key = add_key_row(self.store, provider="openrouter", deployment="friend",
                                      model="m:free", priority=2)
        self.store.update_key(self.friend_key["id"], {"owner_user_id": "other-user-id"})
        self.guest = GuestStore(self.store, "other-user-id")
        self.owner = OwnerStore(self.store)

    def test_keys_and_mutations_are_separate(self):
        self.assertEqual([r["id"] for r in self.guest.list_keys()], [self.friend_key["id"]])
        self.assertEqual([r["id"] for r in self.owner.list_keys()], [self.owner_key["id"]])
        self.assertIsNone(self.guest.get_key(self.owner_key["id"]))
        with self.assertRaises(StoreError):
            self.guest.delete_key(self.owner_key["id"])
        with self.assertRaises(StoreError):
            self.owner.update_key(self.friend_key["id"], {"is_active": False})
        self.assertTrue(self.store.get_key(self.owner_key["id"])["is_active"])

    def test_usage_survives_key_deletion_and_stays_in_its_workspace(self):
        now = datetime.now(timezone.utc)
        row = {"created_at": now.isoformat(), "provider": "openrouter", "model": "m:free",
               "provider_key_id": self.friend_key["id"], "status_code": 200,
               "prompt_tokens": 3, "completion_tokens": 4}
        self.guest.record_usage(row)
        self.owner.record_usage({**row, "provider_key_id": self.owner_key["id"]})
        self.guest.delete_key(self.friend_key["id"])
        self.assertEqual(self.guest.requests_on_day(now.date()), 1)
        self.assertEqual(self.owner.requests_on_day(now.date()), 1)
        self.assertEqual(len(self.guest.recent_rows("usage_history", 10, "created_at.desc")), 1)
        self.assertEqual(self.guest.usage_summary(now.date(), now.date())[0]["tokens_in"], 3)

    def test_guest_panel_does_not_expose_owner_operations(self):
        api = GuestAPI(self.guest, self.store, FakeSupabase(), TEST_ENCRYPTION_KEY)
        status, body = call(api, "GET", "/api/guest/overview", GUEST_AUTH)
        self.assertEqual(status, 200)
        self.assertEqual([r["id"] for r in body["keys"]], [self.friend_key["id"]])
        for path in ("/api/guest/database", "/api/guest/settings", "/api/guest/guests"):
            self.assertEqual(call(api, "GET", path, GUEST_AUTH)[0], 403)
        self.assertEqual(call(api, "POST", "/api/guest/keys", GUEST_AUTH,
                              {"provider": "xai", "label": "paid", "key": "k"})[0], 403)
        self.assertEqual(call(api, "GET", "/api/guest/overview", AUTH)[0], 403)

    def test_guest_central_key_routes_only_guest_pool_and_revocation(self):
        api = GuestAPI(self.guest, self.store, FakeSupabase(), TEST_ENCRYPTION_KEY)
        status, body = call(api, "POST", "/api/guest/central-keys", GUEST_AUTH,
                            {"name": "Friend's app"})
        self.assertEqual(status, 201)
        self.assertEqual(self.store.get_central_key(body["id"])["owner_user_id"], "other-user-id")
        with mock.patch.dict(os.environ, {"ENCRYPTION_KEY": "11" * 32,
                                          "LITELLM_MASTER_KEY": "test-master-key"}):
            gw = Gateway(Config(require_secrets=False), self.store)
        self.assertEqual(gw._client_principal(body["key"]),
                         {"scope": "guest", "user_id": "other-user-id"})
        guest_ids = [m["id"] for m in gw.models_list(self.guest)]
        owner_ids = [m["id"] for m in gw.models_list()]
        self.assertIn("openrouter/m:free", guest_ids)
        self.assertNotIn("openrouter/nvidia/nemotron-3-ultra-550b-a55b:free", guest_ids)
        self.assertIn("openrouter/m:free", owner_ids)
        self.store.set_guest_active("other-user-id", False)
        self.assertIsNone(gw._client_principal(body["key"]))

    def test_router_uses_only_scoped_upstream_key(self):
        upstream = FakeUpstream()
        upstream.set_json("owner", 200, {"choices": [{"message": {"content": "owner"}}]})
        upstream.set_json("friend", 200, {"choices": [{"message": {"content": "friend"}}]})
        payload = {"model": "openrouter/m:free", "messages": [{"role": "user", "content": "Hi"}]}
        Router(self.guest, upstream, TEST_ENCRYPTION_KEY).handle_chat(payload)
        self.assertEqual([call[0] for call in upstream.calls], ["friend"])
        upstream.calls.clear()
        Router(self.owner, upstream, TEST_ENCRYPTION_KEY).handle_chat(payload)
        self.assertEqual([call[0] for call in upstream.calls], ["owner"])

    def test_owner_issues_credential_once(self):
        api = AdminAPI(self.owner, FakeSupabase(), TEST_ENCRYPTION_KEY)
        status, body = call(api, "POST", "/api/admin/guests", AUTH,
                            {"email": "newfriend@example.com"})
        self.assertEqual(status, 201)
        self.assertGreaterEqual(len(body["password"]), 30)
        status, listing = call(api, "GET", "/api/admin/guests", AUTH)
        self.assertEqual(status, 200)
        self.assertNotIn(body["password"], json.dumps(listing))

    def test_http_guest_login_and_model_list_are_scoped(self):
        with mock.patch.dict(os.environ, {"ENCRYPTION_KEY": "11" * 32,
                                          "LITELLM_MASTER_KEY": "test-master-key", "PORT": "0"}):
            gw = Gateway(Config(require_secrets=False), self.store)
        gw.supabase = FakeSupabase()
        gw.admin.supabase = gw.supabase
        personal = GuestAPI(self.guest, self.store, gw.supabase, TEST_ENCRYPTION_KEY)
        status, key = call(personal, "POST", "/api/guest/central-keys", GUEST_AUTH,
                           {"name": "Private client"})
        self.assertEqual(status, 201)
        server = make_server(gw)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            def get(path, token):
                request = urllib.request.Request(url + path,
                    headers={"Authorization": "Bearer " + token})
                try:
                    with urllib.request.urlopen(request, timeout=3) as response:
                        return response.status, json.load(response)
                except urllib.error.HTTPError as exc:
                    return exc.code, json.load(exc)
            code, data = get("/api/guest/overview", "user-jwt")
            self.assertEqual(code, 200)
            self.assertEqual([r["id"] for r in data["keys"]], [self.friend_key["id"]])
            self.assertEqual(get("/api/admin/overview", "user-jwt")[0], 403)
            code, data = get("/v1/models", key["key"])
            self.assertEqual(code, 200)
            self.assertNotIn("openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                             [model["id"] for model in data["data"]])
        finally:
            server.shutdown()
            server.server_close()

