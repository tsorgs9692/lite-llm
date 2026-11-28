"""Tests for the Supabase REST client (server/supabase_client.py).

Pins the 2026-11-28 live failure: PostgREST intermittently
resets a connection mid-call, and urllib raises http.client
exceptions (RemoteDisconnected / BadStatusLine / IncompleteRead)
straight out of getresponse()/read() — none of them is a
URLError, so they used to escape the store layer unwrapped. One
of them subclasses ConnectionResetError, which the gateway
mistook for a client disconnect and silently dropped the request
for. Every transport failure must arrive as a SupabaseError, and
reads retry (idempotent) while writes never do (a retried write
whose response was lost after commit would double-apply).
"""
import http.client
import json
import unittest
import urllib.error
from unittest import mock

from ..supabase_client import SupabaseClient, SupabaseError


class _FakeResponse:
    """Minimal urlopen response: context manager + read + headers."""

    def __init__(self, body: bytes, headers=None):
        self._body = body
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


def _json_response(payload):
    return _FakeResponse(json.dumps(payload).encode("utf-8"))


def _client():
    return SupabaseClient(
        "https://example.supabase.co", "anon-key", "service-key", timeout=5
    )


class TestTransportErrors(unittest.TestCase):
    def test_get_retries_a_single_reset_then_succeeds(self):
        rows = [{"id": "k1"}, {"id": "k2"}]
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise http.client.RemoteDisconnected(
                    "Remote end closed connection without response"
                )
            return _json_response(rows)

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            self.assertEqual(_client().select("provider_keys"), rows)
        self.assertEqual(calls["n"], 2)

    def test_get_persistent_reset_becomes_supabase_error_not_raw(self):
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            raise http.client.RemoteDisconnected(
                "Remote end closed connection without response"
            )

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            with self.assertRaises(SupabaseError) as caught:
                _client().select("provider_keys")
        # 1 attempt + 2 retries, then a wrapped SupabaseError.
        self.assertEqual(calls["n"], 3)
        self.assertIn("network error", str(caught.exception))

    def test_post_never_retries_a_reset(self):
        """A write whose response was lost may already have
        committed — retrying it could double-apply (e.g. two
        usage_history rows for one request)."""
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            raise http.client.RemoteDisconnected(
                "Remote end closed connection without response"
            )

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            with self.assertRaises(SupabaseError):
                _client().insert("usage_history", {"provider": "openrouter"})
        self.assertEqual(calls["n"], 1)

    def test_http_error_is_never_retried(self):
        """A real PostgREST response (4xx/5xx) is an answer, not a
        transport failure — one attempt, wrapped with its status."""
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            raise urllib.error.HTTPError(
                req.full_url, 500, "Internal Server Error", {}, None
            )

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            with self.assertRaises(SupabaseError) as caught:
                _client().select("provider_keys")
        self.assertEqual(calls["n"], 1)
        self.assertEqual(caught.exception.status, 500)

    def test_incomplete_read_on_get_is_wrapped_and_retried(self):
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise http.client.IncompleteRead(b'{"id":', 10)
            return _json_response([{"id": "k1"}])

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            self.assertEqual(_client().select("provider_keys"), [{"id": "k1"}])
        self.assertEqual(calls["n"], 2)

    def test_count_retries_a_reset(self):
        calls = {"n": 0}

        def _urlopen(req, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise http.client.RemoteDisconnected(
                    "Remote end closed connection without response"
                )
            return _FakeResponse(b"", headers={"Content-Range": "0-9/42"})

        with (
            mock.patch("urllib.request.urlopen", side_effect=_urlopen),
            mock.patch("server.supabase_client.time.sleep"),
        ):
            self.assertEqual(_client().count("usage_history"), 42)
        self.assertEqual(calls["n"], 2)


if __name__ == "__main__":
    unittest.main()
