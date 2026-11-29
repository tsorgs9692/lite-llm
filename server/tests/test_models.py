"""Tests for the /v1/models list builder (server/models.py).

The list is what a central-key client (e.g. AntiGravity's model
picker) sees, and what the panel's Central Key section shows.
It must contain ONLY ids a client can actually request — combo
names and "provider/model" strings — in fallback order: the
default combo first, then its steps, then the rest.
"""
import unittest

from ..models import build_models_list
from .fakes import add_key_row, seeded_store

CHAT = "chat"
NEMOTRON = "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free"
LLAMA = "nvidia_nim/meta/llama-3.2-90b-vision-instruct"
FLASH = "gemini/gemini-2.5-flash"


class TestModelsList(unittest.TestCase):
    def test_fallback_order_chat_then_steps(self):
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                    model="meta/llama-3.2-90b-vision-instruct", priority=1)
        add_key_row(store, provider="gemini", deployment="gemini",
                    model="gemini-2.5-flash", priority=1)
        ids = [m["id"] for m in build_models_list(store)]
        # The chain first, then its steps in fallback order:
        # OpenRouter free Nemotron, then NVIDIA free Llama, then
        # Gemini free Flash. No deployment ids (or-1/nvidia/gemini)
        # — those were never requestable (the router 404s them).
        self.assertEqual(ids[:4], [CHAT, NEMOTRON, LLAMA, FLASH])
        self.assertNotIn("or-1", ids)
        self.assertNotIn("nvidia", ids)
        self.assertNotIn("gemini", ids)
        for entry in build_models_list(store):
            self.assertEqual(entry["object"], "model")
            self.assertEqual(entry["owned_by"], "lite-llm")

    def test_every_listed_id_is_requestable(self):
        # Every id must be either a combo name or a
        # "provider/model" string (the two shapes the router
        # resolves). A bare deployment id is neither.
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        combos = {c["name"] for c in store.list_combos()}
        for entry in build_models_list(store):
            model_id = entry["id"]
            self.assertTrue(
                model_id in combos or "/" in model_id,
                f"{model_id!r} is not a combo name or provider/model",
            )

    def test_verified_discovered_models_appear_once(self):
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        add_key_row(store, provider="openrouter", deployment="or-2",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=2)
        # Two keys, overlapping discovered lists: each model once.
        for row in store.list_keys(active_only=True):
            store.update_key(row["id"], {
                "discovered_models": [
                    "meta/llama-3.1-8b-instruct:free",
                    "nvidia/nemotron-3-ultra-550b-a55b:free",
                ],
                "models_status": "verified",
                "meta": {"model_probes": {
                    "meta/llama-3.1-8b-instruct:free": {"status": "working"},
                    "nvidia/nemotron-3-ultra-550b-a55b:free": {"status": "working"},
                }},
            })
        ids = [m["id"] for m in build_models_list(store)]
        self.assertIn("openrouter/meta/llama-3.1-8b-instruct:free", ids)
        self.assertEqual(ids.count(NEMOTRON), 1)
        self.assertEqual(ids.count("openrouter/meta/llama-3.1-8b-instruct:free"), 1)

    def test_listed_but_failed_probe_is_not_advertised(self):
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        row = store.list_keys(active_only=True)[0]
        store.update_key(row["id"], {
            "discovered_models": ["meta/unavailable:free"],
            "models_status": "verified",
            "meta": {"model_probes": {"meta/unavailable:free": {"status": "failed"}}},
        })
        ids = [m["id"] for m in build_models_list(store)]
        self.assertNotIn("openrouter/meta/unavailable:free", ids)

    def test_unverified_or_failed_models_do_not_appear(self):
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        row = store.list_keys(active_only=True)[0]
        store.update_key(row["id"], {
            "discovered_models": ["meta/llama-3.1-8b-instruct:free"],
            "models_status": "failed",
        })
        ids = [m["id"] for m in build_models_list(store)]
        self.assertNotIn("openrouter/meta/llama-3.1-8b-instruct:free", ids)

    def test_disabled_keys_contribute_nothing(self):
        store = seeded_store()
        add_key_row(store, provider="gemini", deployment="gemini",
                    model="gemini-2.5-flash", priority=1)
        row = store.list_keys(active_only=False)[0]
        store.update_key(row["id"], {"is_active": False})
        ids = [m["id"] for m in build_models_list(store)]
        # The only key is disabled, so nothing is requestable —
        # not even the chat combo's Gemini step.
        self.assertEqual(ids, [])

    def test_combo_steps_without_installed_key_do_not_appear(self):
        # Only OpenRouter keys installed: the chat combo's NVIDIA
        # and Gemini steps must not appear — a client picking them
        # would always get 503 "all fallbacks exhausted".
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        ids = [m["id"] for m in build_models_list(store)]
        self.assertEqual(ids, [CHAT, NEMOTRON])
        self.assertNotIn(LLAMA, ids)
        self.assertNotIn(FLASH, ids)

    def test_no_chat_combo_still_lists_key_models(self):
        store = seeded_store()
        store.combos.clear()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        ids = [m["id"] for m in build_models_list(store)]
        self.assertEqual(ids, [NEMOTRON])

    def test_other_combos_come_after_and_sorted(self):
        store = seeded_store()
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        store.upsert_combo({"name": "zebra", "steps": ["gemini/gemini-2.5-flash"], "strategy": "fallback"})
        store.upsert_combo({"name": "alpha", "steps": ["openrouter/nvidia/nemotron-3-ultra-550b-a55b:free"], "strategy": "fallback"})
        ids = [m["id"] for m in build_models_list(store)]
        # "zebra" needs a Gemini key — none installed, so it is not
        # listed; "alpha" only needs OpenRouter, so it is.
        self.assertEqual(ids, [CHAT, NEMOTRON, "alpha"])


if __name__ == "__main__":
    unittest.main()
