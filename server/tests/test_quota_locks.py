"""Tests for the lock + quota helpers (server/locks.py, server/quota.py)."""
import unittest
from datetime import datetime, timedelta, timezone

from ..locks import backoff_ms, format_retry_after, is_locked
from ..quota import is_exhausted, next_reset

UTC = timezone.utc


class TestBackoff(unittest.TestCase):
    def test_ladder(self):
        self.assertEqual(backoff_ms(1), 2_000)
        self.assertEqual(backoff_ms(2), 4_000)
        self.assertEqual(backoff_ms(3), 8_000)
        self.assertEqual(backoff_ms(9), 300_000)  # capped at 5 min

    def test_level_clamped(self):
        self.assertEqual(backoff_ms(0), 2_000)
        self.assertEqual(backoff_ms(99), 300_000)


class TestIsLocked(unittest.TestCase):
    def test_future_lock(self):
        future = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
        self.assertTrue(is_locked(future))

    def test_expired_lock(self):
        past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        self.assertFalse(is_locked(past))

    def test_no_lock(self):
        self.assertFalse(is_locked(None))


class TestRetryAfterFormat(unittest.TestCase):
    def test_formats(self):
        now = datetime.now(UTC)
        self.assertEqual(
            format_retry_after(now + timedelta(seconds=90), now), "1m 30s"
        )
        self.assertEqual(
            format_retry_after(now + timedelta(seconds=3661), now), "1h 1m 1s"
        )


class TestQuota(unittest.TestCase):
    def test_exhausted(self):
        self.assertTrue(is_exhausted(50, 50))
        self.assertTrue(is_exhausted(51, 50))
        self.assertFalse(is_exhausted(49, 50))
        self.assertFalse(is_exhausted(10_000, None))  # no daily cap

    def test_openrouter_reset_is_utc_midnight(self):
        now = datetime(2026, 11, 28, 16, 0, tzinfo=UTC)
        nxt = next_reset("openrouter", now)
        self.assertEqual(nxt, datetime(2026, 11, 29, 0, 0, tzinfo=UTC))

    def test_nvidia_has_no_reset(self):
        self.assertIsNone(next_reset("nvidia_nim"))


if __name__ == "__main__":
    unittest.main()
