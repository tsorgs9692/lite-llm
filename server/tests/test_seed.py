"""Tests for the seed module (server/seed.py)."""
import os
import unittest
from unittest import mock

from .. import seed as seed_module
from ..crypto import decrypt_key
from .fakes import seeded_store

KEY = bytes.fromhex("11" * 32)


class TestSeed(unittest.TestCase):
    def test_seeds_env_keys_idempotently(self):
        store = seeded_store()
        env = {
            "OPENROUTER_API_KEY_1": "sk-or-one-aaaa",
            "OPENROUTER_API_KEY_2": "sk-or-two-bbbb",
            "NVIDIA_API_KEY": "nvapi-test-cccc",
            "NVIDIA_API_KEY_2": "nvapi-test-dddd",
            "GEMINI_API_KEY_2": "AIza-test-eeee",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            changed = seed_module.seed_env_keys(store, KEY)
        self.assertEqual(changed, 5)
        row = store.find_key_by_deployment("or-1")
        self.assertEqual(decrypt_key(row["encrypted_key"], KEY), "sk-or-one-aaaa")
        self.assertEqual(row["key_last4"], "aaaa")
        self.assertEqual(row["priority"], 1)
        self.assertEqual(row["model"], "nvidia/nemotron-3-ultra-550b-a55b:free")
        # Extra keys on the same provider seed with their own
        # deployment + priority and join the same rotation.
        nvidia2 = store.find_key_by_deployment("nvidia-2")
        self.assertEqual(nvidia2["provider"], "nvidia_nim")
        self.assertEqual(nvidia2["priority"], 2)
        self.assertEqual(decrypt_key(nvidia2["encrypted_key"], KEY), "nvapi-test-dddd")
        gemini2 = store.find_key_by_deployment("gemini-2")
        self.assertEqual(gemini2["provider"], "gemini")
        self.assertEqual(gemini2["priority"], 2)
        self.assertEqual(decrypt_key(gemini2["encrypted_key"], KEY), "AIza-test-eeee")
        # Second run: nothing changes.
        with mock.patch.dict(os.environ, env, clear=False):
            changed = seed_module.seed_env_keys(store, KEY)
        self.assertEqual(changed, 0)

    def test_rotated_env_key_updates_row(self):
        store = seeded_store()
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY_1": "sk-or-old-1111"}, clear=False):
            seed_module.seed_env_keys(store, KEY)
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY_1": "sk-or-new-2222"}, clear=False):
            changed = seed_module.seed_env_keys(store, KEY)
        self.assertEqual(changed, 1)
        row = store.find_key_by_deployment("or-1")
        self.assertEqual(decrypt_key(row["encrypted_key"], KEY), "sk-or-new-2222")

    def test_env_key_skipped_when_dashboard_row_has_same_value(self):
        """Dashboard -> Render mirror: a panel-added key is ALSO in
        an env var, so on the redeploy the env change triggers, the
        seed must NOT create a second row for the same key (same
        key rotated twice, two locks, two quota counters)."""
        from .fakes import add_key_row

        store = seeded_store()
        add_key_row(
            store, provider="openrouter", deployment="openrouter-abc123",
            model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=4,
            plaintext="sk-or-friend-7777",
        )
        with mock.patch.dict(
            os.environ, {"OPENROUTER_API_KEY_1": "sk-or-friend-7777"}, clear=False
        ):
            changed = seed_module.seed_env_keys(store, KEY)
        self.assertEqual(changed, 0)
        self.assertIsNone(store.find_key_by_deployment("or-1"))
        rows = store.list_keys(provider="openrouter", active_only=False)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["litellm_deployment"], "openrouter-abc123")

    def test_same_last4_but_different_key_still_seeds(self):
        """The duplicate check is an exact decrypt-compare, not a
        last4 match — two different keys can share a last4."""
        from .fakes import add_key_row

        store = seeded_store()
        add_key_row(
            store, provider="openrouter", deployment="openrouter-abc123",
            model="m", priority=4, plaintext="sk-or-other-aaaa",
        )
        with mock.patch.dict(
            os.environ, {"OPENROUTER_API_KEY_1": "sk-or-friend-aaaa"}, clear=False
        ):
            changed = seed_module.seed_env_keys(store, KEY)
        self.assertEqual(changed, 1)
        row = store.find_key_by_deployment("or-1")
        self.assertEqual(decrypt_key(row["encrypted_key"], KEY), "sk-or-friend-aaaa")

if __name__ == "__main__":
    unittest.main()
