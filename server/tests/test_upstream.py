"""Tests for the upstream client (server/upstream.py).

Pins the non-streaming body cap: a pathological upstream response
must be truncated at MAX_BODY_BYTES instead of buffered whole into
the 512 MB Render free tier.
"""
import unittest
from unittest import mock

from ..upstream import MAX_BODY_BYTES, UpstreamClient


class _FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def getheaders(self):
        return [("Content-Type", "application/json")]

    def read(self, n=-1):
        if n is None or n < 0:
            data, self._body = self._body, b""
            return data
        data, self._body = self._body[:n], self._body[n:]
        return data


class _FakeConnection:
    def __init__(self, response):
        self.response = response
        self.closed = False

    def request(self, method, path, body=None, headers=None):
        pass

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class TestUpstreamBodyCap(unittest.TestCase):
    def _client_with_body(self, body):
        client = UpstreamClient(timeout=5)
        conn = _FakeConnection(_FakeResponse(200, body))
        with mock.patch.object(client, "_connect", return_value=conn):
            result = client.chat_completions(
                deployment="or-1",
                provider="openrouter",
                model="m",
                api_key="sk-test",
                api_base="https://example.invalid/v1",
                payload={"messages": []},
                stream=False,
            )
        return result, conn

    def test_small_body_passes_through_unchanged(self):
        body = b'{"choices": [{"message": {"content": "hi"}}]}'
        result, conn = self._client_with_body(body)
        self.assertEqual(result.body, body)
        self.assertTrue(conn.closed)

    def test_huge_body_is_truncated_at_the_cap(self):
        body = b"x" * (MAX_BODY_BYTES + 1_000_000)
        result, conn = self._client_with_body(body)
        self.assertEqual(len(result.body), MAX_BODY_BYTES)
        self.assertTrue(conn.closed)


if __name__ == "__main__":
    unittest.main()
