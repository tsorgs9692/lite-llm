"""Tests for the supervisor's seed retry loop (server/supervisor.py).

The bug (2026-11-28 audit): the supervisor seeded env keys once at
startup and never retried. If Supabase was down exactly at boot,
the gateway served with NO keys until the next deploy — every chat
request 503'd even after Supabase recovered. The loop retries
until the first success (the seed is idempotent), then exits.
"""
import threading
import unittest
from unittest import mock

from .. import seed as seed_module
from ..supervisor import _seed_loop


class TestSeedLoop(unittest.TestCase):
    def test_retries_until_success_then_exits(self):
        calls = {"n": 0}

        def flaky_seed(store, key):
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("Supabase down")
            return 2

        stop_flag = {"flag": False}
        with mock.patch.object(seed_module, "seed_env_keys", flaky_seed):
            _seed_loop(object(), b"x" * 32, stop_flag, interval_s=0.01)
        self.assertEqual(calls["n"], 3)

    def test_stops_promptly_when_flag_is_set(self):
        def always_fail(store, key):
            raise RuntimeError("Supabase down")

        stop_flag = {"flag": False}
        thread = threading.Thread(
            target=_seed_loop,
            args=(object(), b"x" * 32, stop_flag),
            kwargs={"interval_s": 3600},
            daemon=True,
        )
        with mock.patch.object(seed_module, "seed_env_keys", always_fail):
            thread.start()
            thread.join(timeout=2)
            stop_flag["flag"] = True
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
