"""Tests for per-key free-model auto-discovery (server/discovery.py).

All provider calls are faked (no network): the fetch callable is
injected and returns canned payloads. The key value must never
appear in any returned dict or error message.
"""
import json
import unittest

from ..discovery import DiscoveryError, discover_models

SECRET = "sk-or-very-secret-key-value-1234567890"


def _fake_fetch_factory(payload, *, capture=None, error=None):
    """A fetch(url, headers, timeout) -> parsed JSON, or raising."""
    def fetch(url, headers, timeout):
        if capture is not None:
            capture["url"] = url
            capture["headers"] = dict(headers)
        if error is not None:
            raise error
        return payload
    return fetch


class TestDiscoveryParsing(unittest.TestCase):
    def test_openrouter_keeps_only_free_models(self):
        payload = {"data": [
            {"id": "nvidia/nemotron-3-ultra-550b-a55b:free"},
            {"id": "openai/gpt-4o"},
            {"id": "meta/llama-3.1-8b-instruct:free"},
            {"id": "meta/llama-3.1-8b-instruct:free"},  # duplicate
            {"id": "anthropic/claude-3.5-sonnet"},  # paid
            {"no-id": True},  # malformed entry skipped
        ]}
        result = discover_models(
            "openrouter", SECRET, _fetch=_fake_fetch_factory(payload)
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["models"], [
            "meta/llama-3.1-8b-instruct:free",
            "nvidia/nemotron-3-ultra-550b-a55b:free",
        ])
        self.assertIsNotNone(result["verified_at"])
        self.assertIsNone(result["error"])

    def test_nvidia_keeps_all_models(self):
        payload = {"data": [
            {"id": "meta/llama-3.2-90b-vision-instruct"},
            {"id": "nvidia/nemotron-3.5-lightning-30b-a3b"},
        ]}
        result = discover_models(
            "nvidia_nim", SECRET, _fetch=_fake_fetch_factory(payload)
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["models"], [
            "meta/llama-3.2-90b-vision-instruct",
            "nvidia/nemotron-3.5-lightning-30b-a3b",
        ])

    def test_gemini_keeps_generate_content_models_only(self):
        payload = {"models": [
            {"name": "models/gemini-2.5-flash",
             "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-3.8-flash",
             "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-embedding-001",
             "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-2.0-flash",
             "supportedGenerationMethods": ["generateContent", "countTokens"]},
            {"name": "models/text-bison-001",
             "supportedGenerationMethods": ["generateText"]},
        ]}
        capture = {}
        result = discover_models(
            "gemini", SECRET, _fetch=_fake_fetch_factory(payload, capture=capture)
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["models"], ["gemini-2.5-flash", "gemini-3.8-flash"])
        # Gemini's key travels as ?key= — the URL (with the key)
        # is passed to the fetch only; it must never leak into the
        # result.
        self.assertNotIn(SECRET, json.dumps(result))

    def test_custom_uses_base_url_models(self):
        payload = {"data": [{"id": "llama-3-70b"}]}
        capture = {}
        result = discover_models(
            "custom", SECRET, base_url="https://llama.example.com/v1",
            _fetch=_fake_fetch_factory(payload, capture=capture),
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["models"], ["llama-3-70b"])
        self.assertEqual(capture["url"], "https://llama.example.com/v1/models")
        self.assertEqual(
            capture["headers"], {"Authorization": f"Bearer {SECRET}"}
        )

    def test_openrouter_sends_bearer_auth(self):
        capture = {}
        discover_models(
            "openrouter", SECRET,
            _fetch=_fake_fetch_factory({"data": []}, capture=capture),
        )
        self.assertEqual(
            capture["headers"], {"Authorization": f"Bearer {SECRET}"}
        )
        self.assertEqual(capture["url"], "https://openrouter.ai/api/v1/models")


class TestDiscoveryFailure(unittest.TestCase):
    def test_http_error_is_failed_not_raised(self):
        import urllib.error
        err = urllib.error.HTTPError(
            "https://openrouter.ai/api/v1/models", 401, "Unauthorized", {}, None
        )
        result = discover_models(
            "openrouter", SECRET, _fetch=_fake_fetch_factory(None, error=err)
        )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["models"], [])
        self.assertIn("401", result["error"])
        self.assertIsNone(result["verified_at"])

    def test_network_error_is_failed_not_raised(self):
        import urllib.error
        result = discover_models(
            "openrouter", SECRET,
            _fetch=_fake_fetch_factory(
                None, error=urllib.error.URLError("no route to host")
            ),
        )
        self.assertEqual(result["status"], "failed")
        self.assertNotIn(SECRET, json.dumps(result))

    def test_malformed_payload_is_failed(self):
        result = discover_models(
            "openrouter", SECRET, _fetch=_fake_fetch_factory({"no-data": []})
        )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["models"], [])

    def test_unknown_provider_is_failed(self):
        result = discover_models("nope", SECRET)
        self.assertEqual(result["status"], "failed")
        self.assertIn("unknown provider", result["error"])

    def test_custom_without_https_base_url_is_failed(self):
        result = discover_models("custom", SECRET, base_url="http://x/v1")
        self.assertEqual(result["status"], "failed")

    def test_unexpected_exception_is_failed_not_raised(self):
        def boom(url, headers, timeout):
            raise RuntimeError("weird")
        result = discover_models("openrouter", SECRET, _fetch=boom)
        self.assertEqual(result["status"], "failed")

    def test_no_key_value_anywhere_in_results(self):
        # Every failure path above is checked for leakage too.
        for result in (
            discover_models("openrouter", SECRET,
                            _fetch=_fake_fetch_factory({"no-data": []})),
            discover_models("gemini", SECRET,
                            _fetch=_fake_fetch_factory({"models": []})),
        ):
            self.assertNotIn(SECRET, json.dumps(result))


class TestDiscoveryError(unittest.TestCase):
    def test_http_error_message_has_status_only(self):
        import urllib.error
        err = urllib.error.HTTPError("u", 429, "Too Many", {}, None)
        # The message shape is pinned via discover_models: status
        # only, no URL, no key.
        result = discover_models(
            "openrouter", SECRET,
            _fetch=_fake_fetch_factory(None, error=err),
        )
        self.assertEqual(result["error"], "provider returned HTTP 429")


if __name__ == "__main__":
    unittest.main()
