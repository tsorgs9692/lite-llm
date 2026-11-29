"""Tests for the router wrapper (server/router.py) with fakes.

No network, no Supabase, no live provider: a MemoryStore plus a
scripted FakeUpstream. These pin the 9Router rules:
fill-first drain, 429 fallback + lock, empty-200 failover,
request-scoped 4xx never cooling, all-exhausted 503, daily quota.
"""
import unittest

from ..router import Router
from ..store import MemoryStore, StoreError
from .fakes import (
    FakeUpstream,
    TEST_ENCRYPTION_KEY,
    add_key_row,
    ok_completion,
    seeded_store,
    sse_chunk,
    sse_usage_chunk,
)

OR_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free"
NV_MODEL = "meta/llama-3.2-90b-vision-instruct"
GM_MODEL = "gemini-2.5-flash"
KEY = TEST_ENCRYPTION_KEY


def _router(store, fake):
    return Router(store, fake, KEY)


def _payload(model="chat", stream=False):
    return {
        "model": model,
        "messages": [{"role": "user", "content": "hi"}],
        "stream": stream,
    }


def _three_keys(store):
    k1 = add_key_row(store, provider="openrouter", deployment="or-1",
                     model=OR_MODEL, priority=1, daily_limit=50, label="OR 1")
    k2 = add_key_row(store, provider="openrouter", deployment="or-2",
                     model=OR_MODEL, priority=2, daily_limit=50, label="OR 2")
    kn = add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                     model=NV_MODEL, priority=1, daily_limit=None, label="NV")
    kg = add_key_row(store, provider="gemini", deployment="gemini",
                     model=GM_MODEL, priority=1, daily_limit=20, label="GM")
    return k1, k2, kn, kg


class TestFillFirst(unittest.TestCase):
    def test_gemini_free_default_routes(self):
        store, fake = seeded_store(), FakeUpstream()
        add_key_row(store, provider="gemini", deployment="gemini",
                    model=GM_MODEL, priority=1, daily_limit=20, label="GM")
        fake.set_json("gemini", 200, ok_completion("Gemini OK"))
        result = _router(store, fake).handle_chat(_payload("gemini/" + GM_MODEL))
        self.assertEqual(result.status, 200)
        self.assertIn(b"Gemini OK", result.body)

    def test_extra_model_routes_only_after_working_probe(self):
        store, fake = seeded_store(), FakeUpstream()
        row = add_key_row(store, provider="openrouter", deployment="or-1",
                          model=OR_MODEL, priority=1)
        extra = "vendor/actually-working:free"
        store.update_key(row["id"], {
            "discovered_models": [extra], "models_status": "verified",
            "meta": {"model_probes": {extra: {"status": "failed"}}},
        })
        self.assertEqual(_router(store, fake).handle_chat(_payload("openrouter/" + extra)).status, 503)
        self.assertEqual(fake.calls, [])
        store.update_key(row["id"], {"meta": {"model_probes": {extra: {"status": "working"}}}})
        fake.set_json("or-1", 200, ok_completion("OK"))
        self.assertEqual(_router(store, fake).handle_chat(_payload("openrouter/" + extra)).status, 200)
        self.assertEqual(fake.calls[0][0], "or-1")

    def test_lowest_priority_key_absorbs_everything(self):
        store, fake = seeded_store(), FakeUpstream()
        _three_keys(store)
        fake.set_json("or-1", 200, ok_completion("hello"))
        fake.set_json("or-2", 200, ok_completion("from key 2"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual([c[0] for c in fake.calls], ["or-1"])
        self.assertIn(b"hello", result.body)
        self.assertEqual(len(store.history), 1)
        self.assertEqual(store.history[0]["provider"], "openrouter")
        self.assertEqual(store.get_key(store.history[0]["provider_key_id"])["consecutive_use_count"], 1)

    def test_round_robin_rotates_after_sticky_limit(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        store.update_key(k1["id"], {"last_used_at": "2026-11-28T16:00:00+00:00",
                                    "consecutive_use_count": 3})
        store.update_key(k2["id"], {"last_used_at": "2026-11-28T10:00:00+00:00",
                                    "consecutive_use_count": 0})
        store.set_setting("provider_strategies", {"openrouter": "round-robin"})
        fake.set_json("or-1", 200, ok_completion("one"))
        fake.set_json("or-2", 200, ok_completion("two"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        # MRU key 1 hit its sticky limit (3), so key 2 goes first.
        self.assertEqual(fake.calls[0][0], "or-2")


class TestFallback(unittest.TestCase):
    def test_429_falls_back_and_locks(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        fake.set_error("or-1", 429, "rate limit exceeded for this key")
        fake.set_json("or-2", 200, ok_completion("from key 2"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual([c[0] for c in fake.calls], ["or-1", "or-2"])
        locks = store.list_locks()
        self.assertEqual(len(locks), 1)
        self.assertEqual(locks[0]["provider_key_id"], k1["id"])
        self.assertEqual(locks[0]["backoff_level"], 1)
        self.assertEqual(store.get_key(k1["id"])["backoff_level"], 1)
        # The failure was recorded as a fallback event.
        from datetime import UTC, datetime

        # UTC day, like the router: local date.today() runs a day
        # ahead of UTC between 00:00–05:30 IST and counts the
        # wrong day.
        self.assertEqual(store.fallback_events_on_day(datetime.now(UTC).date()), 1)

    def test_empty_200_json_falls_back_and_locks(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        fake.set_json("or-1", 200, {"choices": [{"message": {"role": "assistant", "content": ""}}]})
        fake.set_json("or-2", 200, ok_completion("real answer"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertIn(b"real answer", result.body)
        self.assertEqual(len(store.list_locks()), 1)
        self.assertEqual(store.list_locks()[0]["provider_key_id"], k1["id"])

    def test_empty_200_stream_falls_back_silently(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        fake.set_stream("or-1", 200, [b"data: [DONE]\n\n"])
        fake.set_stream("or-2", 200, [sse_chunk("streamed"), b"data: [DONE]\n\n"])
        result = _router(store, fake).handle_chat(_payload(stream=True))
        self.assertEqual(result.status, 200)
        relayed = b"".join(result.stream)
        self.assertIn(b"streamed", relayed)
        self.assertNotIn(b"or-1", relayed)
        self.assertEqual(len(store.list_locks()), 1)

    def test_request_scoped_400_advances_without_lock(self):
        store, fake = seeded_store(), FakeUpstream()
        _three_keys(store)
        fake.set_error("or-1", 400, "context length exceeded")
        fake.set_error("nvidia", 400, "context length exceeded")
        fake.set_error("gemini", 400, "context length exceeded")
        result = _router(store, fake).handle_chat(_payload())
        # All steps failed request-scoped: the FIRST response verbatim.
        self.assertEqual(result.status, 400)
        self.assertIn(b"context length exceeded", result.body)
        self.assertEqual(store.list_locks(), [])

    def test_all_keys_locked_returns_503_with_retry_after(self):
        from datetime import datetime, timedelta, timezone

        store, fake = seeded_store(), FakeUpstream()
        k1, k2, kn, kg = _three_keys(store)
        until = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
        for key in (k1, k2, kn, kg):
            store.upsert_lock({
                "provider": key["provider"], "model": key["model"],
                "provider_key_id": key["id"], "locked_until": until,
                "backoff_level": 1, "reason": "test",
            })
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 503)
        self.assertIn("Retry-After", result.headers)
        self.assertIn(b"reset after", result.body)
        self.assertEqual(fake.calls, [])  # nothing was attempted

    def test_daily_quota_skips_exhausted_key(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        # Burn key 1's 50/day in the ledger (dated today, UTC).
        from datetime import UTC, datetime

        today = datetime.now(UTC).date().isoformat()
        for _ in range(50):
            store.record_usage({
                "created_at": today + "T10:00:00+00:00",
                "provider": "openrouter", "model": OR_MODEL,
                "provider_key_id": k1["id"], "endpoint": "/v1/chat/completions",
                "prompt_tokens": 10, "completion_tokens": 5, "cached_tokens": 0,
                "cost_usd": 0, "status_code": 200, "error_type": None,
                "estimated": False,
            })
        fake.set_json("or-1", 200, ok_completion("one"))
        fake.set_json("or-2", 200, ok_completion("two"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual(fake.calls[0][0], "or-2")


class TestKeySwitching(unittest.TestCase):
    """The core requirement: ANY failure on key 1 (429, timeout,
    empty response) must IMMEDIATELY switch to key 2, then key 3,
    then the next provider — and the answer must still come back
    as long as any key works. Only request-scoped errors (400,
    context overflow) are exempt: the key is never cooled for
    those, because retrying the same bad request would fail
    identically."""

    def test_timeout_on_key1_falls_back_to_key2(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, _, _ = _three_keys(store)
        fake.set_unreachable("or-1")  # connect error / timeout
        fake.set_json("or-2", 200, ok_completion("from key 2"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual([c[0] for c in fake.calls], ["or-1", "or-2"])
        self.assertIn(b"from key 2", result.body)
        # Key 1 was cooled (30 s transient lock) for the timeout.
        locks = store.list_locks()
        self.assertEqual(len(locks), 1)
        self.assertEqual(locks[0]["provider_key_id"], k1["id"])

    def test_timeout_then_429_then_success_across_providers(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, kn, kg = _three_keys(store)
        fake.set_unreachable("or-1")
        fake.set_error("or-2", 429, "free-models-per-day")
        fake.set_json("nvidia", 200, ok_completion("from nvidia"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual(
            [c[0] for c in fake.calls], ["or-1", "or-2", "nvidia"]
        )
        self.assertIn(b"from nvidia", result.body)
        locked = {l["provider_key_id"] for l in store.list_locks()}
        self.assertEqual(locked, {k1["id"], k2["id"]})

    def test_empty_200_then_timeout_then_success(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, k2, kn, kg = _three_keys(store)
        fake.set_json("or-1", 200, {"choices": [{"message": {"role": "assistant", "content": ""}}]})
        fake.set_unreachable("or-2")
        fake.set_json("nvidia", 200, ok_completion("from nvidia"))
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual(
            [c[0] for c in fake.calls], ["or-1", "or-2", "nvidia"]
        )
        self.assertIn(b"from nvidia", result.body)


class TestStreamingAndUsage(unittest.TestCase):
    def test_streaming_success_relays_and_records_usage(self):
        store, fake = seeded_store(), FakeUpstream()
        _three_keys(store)
        fake.set_stream("or-1", 200, [
            sse_chunk("hel"), sse_chunk("lo"),
            sse_usage_chunk(10, 5), b"data: [DONE]\n\n",
        ])
        result = _router(store, fake).handle_chat(_payload(stream=True))
        self.assertEqual(result.status, 200)
        relayed = b"".join(result.stream)
        self.assertIn(b"hel", relayed)
        self.assertIn(b"lo", relayed)
        self.assertEqual(len(store.history), 1)
        self.assertEqual(store.history[0]["prompt_tokens"], 10)
        self.assertEqual(store.history[0]["completion_tokens"], 5)
        self.assertFalse(store.history[0]["estimated"])

    def test_usage_estimated_when_provider_omits_it(self):
        store, fake = seeded_store(), FakeUpstream()
        _three_keys(store)
        fake.set_json("or-1", 200, ok_completion("hello"))  # no usage object
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertEqual(len(store.history), 1)
        row = store.history[0]
        self.assertTrue(row["estimated"])
        self.assertGreaterEqual(row["prompt_tokens"], 2000)  # +2000 buffer

    def test_unknown_model_404(self):
        store, fake = seeded_store(), FakeUpstream()
        result = _router(store, fake).handle_chat(_payload(model="nope"))
        self.assertEqual(result.status, 404)

    def test_deferred_strategy_501(self):
        store, fake = seeded_store(), FakeUpstream()
        store.upsert_combo({
            "name": "smart-test",
            "steps": ["openrouter/" + OR_MODEL],
            "strategy": "smart",
        })
        result = _router(store, fake).handle_chat(_payload(model="smart-test"))
        self.assertEqual(result.status, 501)

    def test_paid_step_skipped_when_disabled(self):
        store, fake = seeded_store(), FakeUpstream()
        k1, _, _, _ = _three_keys(store)
        store.upsert_combo({
            "name": "paid-test",
            "steps": ["xai/grok-4.3", "openrouter/" + OR_MODEL],
            "strategy": "fallback",
        })
        fake.set_json("or-1", 200, ok_completion("fallback answer"))
        result = _router(store, fake).handle_chat(_payload(model="paid-test"))
        self.assertEqual(result.status, 200)
        self.assertEqual([c[0] for c in fake.calls], ["or-1"])


class _FailingBookkeepingStore(MemoryStore):
    """A MemoryStore whose bookkeeping writes fail once armed, like
    a Supabase blip mid-request: usage rows, lock rows and lock
    deletes raise StoreError. Routing reads and key patches still
    work — the router must answer the client anyway (the row is
    lost, the answer is not). Live 2026-11-28: a dropped
    PostgREST connection inside record_usage turned an
    already-successful upstream answer into a dropped client
    connection."""

    def __init__(self):
        super().__init__()
        self.fail_bookkeeping = False

    def record_usage(self, row):
        if self.fail_bookkeeping:
            raise StoreError("simulated Supabase blip")
        return super().record_usage(row)

    def upsert_lock(self, row):
        if self.fail_bookkeeping:
            raise StoreError("simulated Supabase blip")
        return super().upsert_lock(row)

    def delete_lock(self, provider, model, key_id):
        if self.fail_bookkeeping:
            raise StoreError("simulated Supabase blip")
        return super().delete_lock(provider, model, key_id)


class TestBookkeepingFailure(unittest.TestCase):
    def test_success_still_answers_when_record_usage_fails(self):
        store = seeded_store(_FailingBookkeepingStore())
        _three_keys(store)
        fake = FakeUpstream()
        fake.set_json("or-1", 200, ok_completion("hello"))
        store.fail_bookkeeping = True
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertIn(b"hello", result.body)

    def test_fallback_still_proceeds_when_lock_write_fails(self):
        store = seeded_store(_FailingBookkeepingStore())
        _three_keys(store)
        fake = FakeUpstream()
        fake.set_error("or-1", 429, "rate limit")
        fake.set_json("or-2", 200, ok_completion("from key 2"))
        store.fail_bookkeeping = True
        result = _router(store, fake).handle_chat(_payload())
        self.assertEqual(result.status, 200)
        self.assertIn(b"from key 2", result.body)
        self.assertEqual([c[0] for c in fake.calls], ["or-1", "or-2"])


if __name__ == "__main__":
    unittest.main()
