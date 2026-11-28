"""Tests for the provider registry (server/providers.py).

Pins the 2026-11-28 daily_limit bug: validate_key read
``data.limit`` from OpenRouter's GET /api/v1/key as the daily
request cap. ``data.limit`` is the key's CREDIT limit in USD — a
spending cap on paid models (onboarding keys ship with $100).
The daily free-model request ceiling is
``data.free_model_daily_requests.limit`` (50/day, or 1,000/day
once the account has bought >= $10 of credits in its lifetime).
Source: https://openrouter.ai/docs/api_reference/limits
"""
import json
import unittest
import urllib.error
from unittest import mock

from ..providers import validate_key


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


def _key_payload(**data):
    return _FakeResponse(json.dumps({"data": data}).encode("utf-8"))


class TestOpenRouterDailyLimit(unittest.TestCase):
    def _validate(self, payload):
        with mock.patch(
            "urllib.request.urlopen", return_value=payload
        ):
            return validate_key("openrouter", "sk-or-v1-test")

    def test_daily_limit_comes_from_free_model_counter_not_credit_limit(self):
        # The live case: an onboarding key reports limit=100 ($100
        # credit cap) and a 50/day free-model ceiling. The card
        # must show 50, not 100.
        result = self._validate(
            _key_payload(
                limit=100,
                usage=0.0,
                free_model_daily_requests={"used": 5, "limit": 50, "remaining": 45},
            )
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.daily_limit, 50)

    def test_daily_limit_1000_for_funded_account(self):
        result = self._validate(
            _key_payload(
                limit=100,
                usage=0.0,
                free_model_daily_requests={"used": 0, "limit": 1000, "remaining": 1000},
            )
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.daily_limit, 1000)

    def test_daily_limit_falls_back_to_50_without_counter(self):
        # Older/alternate response shape: no free_model_daily_requests
        # at all — the entry default applies, never data.limit.
        result = self._validate(_key_payload(limit=100, usage=0.0))
        self.assertTrue(result.ok)
        self.assertEqual(result.daily_limit, 50)

    def test_daily_limit_ignores_non_numeric_counter(self):
        result = self._validate(
            _key_payload(
                limit=100,
                free_model_daily_requests={"used": 0, "limit": "50", "remaining": 50},
            )
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.daily_limit, 50)

    def test_invalid_key_rejected(self):
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.HTTPError(
                "https://openrouter.ai/api/v1/key", 401, "Unauthorized", {}, None
            ),
        ):
            result = validate_key("openrouter", "sk-or-v1-bad")
        self.assertFalse(result.ok)
        self.assertIsNone(result.daily_limit)

    def test_other_providers_keep_entry_default(self):
        # Only OpenRouter's validate reads a live limit; NVIDIA's
        # entry default (no daily cap) must pass through untouched.
        with mock.patch(
            "urllib.request.urlopen", return_value=_FakeResponse(b"{}")
        ):
            result = validate_key("nvidia_nim", "nvapi-test")
        self.assertTrue(result.ok)
        self.assertIsNone(result.daily_limit)


if __name__ == "__main__":
    unittest.main()
