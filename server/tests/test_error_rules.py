"""Tests for the error-classification table (server/error_rules.py).

The table is data, so these tests pin its behaviour: text rules
before status rules, request-scoped 4xx never cooling, and the
transient default for everything unmatched.
"""
import unittest

from ..error_rules import classify, is_daily_cap_error, is_upstream_provider_429


class TestClassify(unittest.TestCase):
    def test_rate_limit_text_beats_status(self):
        # A 400 body saying "rate limit" is a backoff, not request-scoped:
        # text rules are evaluated before status rules.
        result = classify(400, "Rate limit exceeded for this account")
        self.assertEqual(result.action, "backoff")

    def test_429_status_backoff(self):
        self.assertEqual(classify(429, "Too Many Requests").action, "backoff")

    def test_auth_statuses_fixed_two_minutes(self):
        for status in (401, 402, 403, 404):
            result = classify(status, "some error")
            self.assertEqual(result.action, "fixed")
            self.assertEqual(result.cooldown_ms, 120_000)

    def test_no_credentials_text(self):
        result = classify(401, "No credentials provided")
        self.assertEqual(result.action, "fixed")
        self.assertEqual(result.cooldown_ms, 120_000)

    def test_request_not_allowed_five_seconds(self):
        result = classify(403, "request not allowed for this key")
        self.assertEqual(result.action, "fixed")
        self.assertEqual(result.cooldown_ms, 5_000)

    def test_nvidia_degraded_model_scoped(self):
        result = classify(200, "model degraded, try later")
        self.assertEqual(result.action, "fixed")
        self.assertEqual(result.cooldown_ms, 900_000)
        self.assertTrue(result.model_scoped_only)

    def test_request_scoped_4xx_never_cools(self):
        for status in (400, 413, 422, 431):
            result = classify(status, "context length exceeded")
            self.assertEqual(result.action, "request_scoped")
            self.assertEqual(result.cooldown_ms, 0)
            self.assertTrue(result.should_fallback)
        # 404 is an auth-rule status, not request-scoped.
        self.assertEqual(classify(404, "not found").action, "fixed")

    def test_unmatched_5xx_transient(self):
        for status in (500, 502, 503, 504):
            result = classify(status, "bad gateway")
            self.assertEqual(result.action, "transient")
            self.assertEqual(result.cooldown_ms, 30_000)

    def test_network_error_transient(self):
        result = classify(None, "")
        self.assertEqual(result.action, "transient")
        self.assertEqual(result.cooldown_ms, 30_000)

    def test_insufficient_credit_text(self):
        self.assertEqual(
            classify(402, "Insufficient credit balance").action, "backoff"
        )

    def test_overloaded_text(self):
        self.assertEqual(classify(503, "model overloaded").action, "backoff")


class TestCapDetection(unittest.TestCase):
    def test_daily_cap_marker(self):
        self.assertTrue(
            is_daily_cap_error("free-models-per-day limit reached for today")
        )
        self.assertFalse(is_daily_cap_error("rate limit, try again in 60s"))

    def test_upstream_provider_marker(self):
        self.assertTrue(
            is_upstream_provider_429('{"error": {"metadata": {"provider_code": 429}}}')
        )
        self.assertFalse(is_upstream_provider_429("plain rate limit"))


if __name__ == "__main__":
    unittest.main()
