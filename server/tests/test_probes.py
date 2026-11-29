import unittest
from unittest import mock

from ..probes import probe_model
from ..upstream import ChatResponse


class TestModelProbe(unittest.TestCase):
    def test_real_nonempty_chat_response_is_working(self):
        response = ChatResponse(200, {}, b'{"choices":[{"message":{"content":"OK"}}]}')
        with mock.patch("server.probes.UpstreamClient") as client:
            client.return_value.chat_completions.return_value = response
            result = probe_model("openrouter", "vendor/working:free", "secret")
        self.assertEqual(result["status"], "working")
        payload = client.return_value.chat_completions.call_args.kwargs["payload"]
        self.assertEqual(payload["max_tokens"], 128)
        self.assertNotIn("secret", str(result))
        self.assertNotIn("OK", str(result))

    def test_listed_but_empty_chat_is_failed(self):
        response = ChatResponse(200, {}, b'{"choices":[{"message":{"content":""}}]}')
        with mock.patch("server.probes.UpstreamClient") as client:
            client.return_value.chat_completions.return_value = response
            result = probe_model("openrouter", "vendor/empty:free", "secret")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "empty chat response")

    def test_paid_and_nonfree_openrouter_are_never_called(self):
        with mock.patch("server.probes.UpstreamClient") as client:
            self.assertEqual(probe_model("xai", "grok-4", "secret")["status"], "skipped")
            self.assertEqual(probe_model("openrouter", "paid/model", "secret")["status"], "skipped")
        client.assert_not_called()
