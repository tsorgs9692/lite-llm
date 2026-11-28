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

if __name__ == "__main__":
    unittest.main()
