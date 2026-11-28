"""HTTP-level tests for the gateway server (server/gateway.py).

These run the REAL ThreadingHTTPServer on a loopback port. They pin
the 2026-11-28 Render hang: an unauthenticated POST used to be
answered 401 WITHOUT reading the request body, leaving the bytes in
the socket — the host's reverse proxy then hung for 30 s waiting
for the upstream to finish reading. The gateway now reads the body
before the auth check (and closes the connection on 401), so the
exchange completes immediately for Content-Length and chunked
bodies alike.
"""
import http.client
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from ..config import Config
from ..gateway import Gateway, make_server
from ..store import MemoryStore

MASTER = "test-central-key-0123456789abcdef"
ENC_HEX = "11" * 32


def _request(port, method, path, body=None, headers=None, timeout=10):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method, data=data, headers=hdrs
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class TestGatewayHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = {
            "ENCRYPTION_KEY": ENC_HEX,
            "LITELLM_MASTER_KEY": MASTER,
            "PORT": "0",  # unused: make_server binds its own port below
        }
        cls._patch = mock.patch.dict(os.environ, env, clear=False)
        cls._patch.start()
        config = Config(require_secrets=False)
        cls.gateway = Gateway(config, MemoryStore())
        cls.server = make_server(cls.gateway)
        # PORT=0 above: the OS picked an ephemeral port at bind time.
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._patch.stop()

    def test_health_200(self):
        status, body = _request(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_unauthenticated_post_returns_401_fast(self):
        # Must NOT hang: the body is read before the auth check.
        status, body = _request(
            self.port, "POST", "/v1/chat/completions",
            body={"model": "chat", "messages": [{"role": "user", "content": "hi"}]},
            timeout=5,
        )
        self.assertEqual(status, 401)
        self.assertIn(b"invalid or missing central API key", body)

    def test_unauthenticated_chunked_post_returns_401_fast(self):
        # Chunked bodies have no Content-Length; the gateway reads
        # the chunks, then 401s. Previously the chunk-size line was
        # parsed as a garbage request (400 in the log) and proxies hung.
        status, body = _request(
            self.port, "POST", "/v1/chat/completions",
            body=b'3c\r\n{"model":"chat","messages":[{"role":"user","content":"hi"}]}\r\n0\r\n\r\n',
            headers={"Transfer-Encoding": "chunked"},
            timeout=5,
        )
        self.assertEqual(status, 401)

    def test_authenticated_unknown_model_404(self):
        status, _ = _request(
            self.port, "POST", "/v1/chat/completions",
            body={"model": "chat", "messages": [{"role": "user", "content": "hi"}]},
            headers={"Authorization": f"Bearer {MASTER}"},
            timeout=5,
        )
        self.assertEqual(status, 404)

    def test_malformed_content_length_returns_400_not_500(self):
        # A non-numeric Content-Length is a client error (400), not
        # a server error — the old int() call raised ValueError into
        # the generic 500 handler. urllib cannot send a malformed
        # header, so this goes over a raw socket.
        import socket

        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(
                b"POST /v1/chat/completions HTTP/1.1\r\n"
                b"Host: x\r\nContent-Length: abc\r\n\r\n{}"
            )
            sock.settimeout(5)
            data = b""
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
        self.assertTrue(data.startswith(b"HTTP/1.1 400"), data[:60])

    def test_health_ping_is_cached_for_a_few_seconds(self):
        # /health must not turn into a Supabase call per hit: the
        # ping result is cached for HEALTH_CACHE_S.
        from ..gateway import HEALTH_CACHE_S

        self.assertGreater(HEALTH_CACHE_S, 0)
        calls = {"n": 0}

        def counting_ping():
            calls["n"] += 1
            return True

        gateway = self.gateway
        gateway._health_cache = (0.0, False)
        with mock.patch.object(gateway.supabase, "ping", counting_ping):
            status, _ = _request(self.port, "GET", "/health")
            self.assertEqual(status, 200)
            status, _ = _request(self.port, "GET", "/health")
            self.assertEqual(status, 200)
        self.assertEqual(calls["n"], 1)

    def test_chat_semaphore_exhausted_returns_503(self):
        # With no chat slot free, a chat POST gets an immediate 503
        # + Retry-After instead of a thread and a body buffer.
        import threading

        gateway = self.gateway
        original = gateway._chat_semaphore
        gateway._chat_semaphore = threading.Semaphore(0)
        try:
            status, body = _request(
                self.port, "POST", "/v1/chat/completions",
                body={"model": "chat", "messages": [{"role": "user", "content": "hi"}]},
                timeout=5,
            )
            self.assertEqual(status, 503)
            self.assertIn(b"gateway busy", body)
        finally:
            gateway._chat_semaphore = original

    def test_public_config_returns_only_public_values(self):
        # The admin panel fetches this before login so it can reach
        # GoTrue without baked-in config. It must never return a
        # secret: no service-role key, no encryption key, no master key.
        status, raw = _request(self.port, "GET", "/api/admin/config", timeout=5)
        self.assertEqual(status, 200)
        body = json.loads(raw.decode("utf-8"))
        self.assertIn("supabase_url", body)
        self.assertIn("supabase_anon_key", body)
        self.assertNotIn("service_role", json.dumps(body))
        self.assertNotIn("master", json.dumps(body).lower())
        self.assertNotIn("encryption", json.dumps(body).lower())

    def test_v1_models_needs_central_key(self):
        status, _ = _request(self.port, "GET", "/v1/models", timeout=5)
        self.assertEqual(status, 401)

    def test_v1_models_lists_fallback_chain_first(self):
        # An authenticated central-key call returns the models a
        # client can actually request, in fallback order: the
        # "chat" combo, then OpenRouter free Nemotron, NVIDIA free
        # Llama, Gemini free Flash. Deployment ids (or-1, nvidia,
        # gemini) are NOT listed — the router cannot resolve them.
        store = self.gateway.store
        store.upsert_combo({
            "name": "chat",
            "steps": [
                "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                "nvidia_nim/meta/llama-3.2-90b-vision-instruct",
                "gemini/gemini-2.5-flash",
            ],
            "strategy": "fallback",
        })
        from .fakes import add_key_row
        add_key_row(store, provider="openrouter", deployment="or-1",
                    model="nvidia/nemotron-3-ultra-550b-a55b:free", priority=1)
        add_key_row(store, provider="nvidia_nim", deployment="nvidia",
                    model="meta/llama-3.2-90b-vision-instruct", priority=1)
        add_key_row(store, provider="gemini", deployment="gemini",
                    model="gemini-2.5-flash", priority=1)
        try:
            status, raw = _request(
                self.port, "GET", "/v1/models", timeout=5,
                headers={"Authorization": f"Bearer {MASTER}"},
            )
            self.assertEqual(status, 200)
            body = json.loads(raw.decode("utf-8"))
            self.assertEqual(body["object"], "list")
            ids = [m["id"] for m in body["data"]]
            self.assertEqual(ids[:4], [
                "chat",
                "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                "nvidia_nim/meta/llama-3.2-90b-vision-instruct",
                "gemini/gemini-2.5-flash",
            ])
            self.assertNotIn("or-1", ids)
        finally:
            # Leave the shared store clean for other tests.
            for row in list(store.list_keys(active_only=False)):
                store.delete_key(str(row["id"]))
            store.combos.clear()

    def test_handler_logic_connection_reset_answers_500_not_dropped(self):
        """A RemoteDisconnected raised INSIDE the handler (a store /
        upstream client resetting, as PostgREST did live on
        2026-11-28) must answer 500 JSON — not silently drop the
        connection. RemoteDisconnected subclasses
        ConnectionResetError, which the handler used to mistake for
        a client that went away: the request died with no response
        at all. A dropped connection here fails the test outright
        (urllib raises RemoteDisconnected instead of returning)."""
        class ResettingStore(MemoryStore):
            def list_combos(self):
                raise http.client.RemoteDisconnected(
                    "Remote end closed connection without response"
                )

        config = Config(require_secrets=False)
        gateway = Gateway(config, ResettingStore())
        server = make_server(gateway)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, body = _request(
                port, "GET", "/v1/models", timeout=5,
                headers={"Authorization": f"Bearer {MASTER}"},
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(status, 500)
        self.assertIn(b"internal error", body)


if __name__ == "__main__":
    unittest.main()
