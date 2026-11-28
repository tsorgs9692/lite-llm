"""Gateway HTTP server — the single front door on $PORT.

One Render free web service exposes exactly one public port, so
the gateway is the entrypoint and LiteLLM runs behind it on
localhost:4000 (started by server/supervisor.py). Routing:

  GET  /health                  gateway health (always 200; the
                                JSON reports LiteLLM + Supabase)
  /api/admin/*                  thin admin backend (in-process)
  POST /v1/chat/completions     router wrapper (two nested loops)
  GET  /v1/models               merged list: LiteLLM deployments
                                + combo names
  everything else               reverse proxy to LiteLLM with the
                                client's own auth (LiteLLM enforces
                                it — e.g. /ui needs the master key).
                                NOTE: proxied endpoints bypass the
                                router's fallback rules; only
                                /v1/chat/completions gets them.

Central-key auth: /v1/* calls are validated by probing LiteLLM
(GET /v1/models with the client's token). Results are cached
in-memory for GATEWAY_KEY_PROBE_TTL seconds — a cache, not
durable state; a restart just re-probes. The router then calls
LiteLLM with the MASTER key per attempt (see litellm_client.py).

Streaming: chat completions stream with chunked transfer
encoding; the router peeks for content before relaying, so an
empty upstream stream never reaches the client.

Security: never logs prompt/response bodies or full keys.
Only method/path/status/duration are logged.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import logging
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .admin_api import AdminAPI
from .config import Config
from .litellm_client import LiteLLMClient
from .router import Router
from .store import Store

log = logging.getLogger("lite-llm.gateway")

_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}


class _KeyProbeCache:
    """Short-TTL cache of central-key probe results (memory only)."""

    def __init__(self, ttl_seconds: int = 60, max_entries: int = 1000) -> None:
        self.ttl = ttl_seconds
        self.max_entries = max_entries
        self._cache: dict[str, tuple[bool, float]] = {}

    def get(self, token: str) -> bool | None:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        entry = self._cache.get(digest)
        if entry is None:
            return None
        valid, expires = entry
        if time.monotonic() > expires:
            del self._cache[digest]
            return None
        return valid

    def put(self, token: str, valid: bool) -> None:
        if len(self._cache) >= self.max_entries:
            oldest = min(self._cache, key=lambda k: self._cache[k][1])
            del self._cache[oldest]
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self._cache[digest] = (valid, time.monotonic() + self.ttl)


class Gateway:
    """Wires the store, router, admin API and LiteLLM client together."""

    def __init__(self, config: Config, store: Store) -> None:
        self.config = config
        self.store = store
        self.litellm = LiteLLMClient(
            config.litellm_url, config.litellm_master_key or "", timeout=config.request_timeout
        )
        from .supabase_client import SupabaseClient

        self.supabase = SupabaseClient(
            config.supabase_url or "",
            config.supabase_anon_key or "",
            config.supabase_service_role_key or "",
            timeout=30,
        )
        self.router = Router(store, self.litellm, config.encryption_key)
        self.admin = AdminAPI(store, self.supabase, self.litellm, config.encryption_key)
        self.probe_cache = _KeyProbeCache(ttl_seconds=config.key_probe_ttl)

    # -- central-key auth -------------------------------------------------
    def _bearer_token(self, headers) -> str:
        auth = headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _client_key_valid(self, token: str) -> bool:
        if not token:
            return False
        cached = self.probe_cache.get(token)
        if cached is not None:
            return cached
        valid = self.litellm.probe_key(token)
        self.probe_cache.put(token, valid)
        return valid

    def _unauthorized(self) -> tuple[int, dict, bytes]:
        body = json.dumps(
            {"error": {"message": "invalid or missing central API key", "code": 401}}
        ).encode("utf-8")
        return 401, {"Content-Type": "application/json"}, body

    # -- /v1/models ----------------------------------------------------------
    def models_list(self) -> list[dict]:
        models = [
            {"id": m.get("id"), "object": "model", "owned_by": "lite-llm"}
            for m in self.litellm.list_models()
            if m.get("id")
        ]
        seen = {m["id"] for m in models}
        for combo in self.store.list_combos():
            name = combo.get("name")
            if name and name not in seen:
                models.append({"id": name, "object": "model", "owned_by": "lite-llm"})
                seen.add(name)
        return models


def make_handler(gateway: Gateway):
    config = gateway.config

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "lite-llm-gateway/1.0"

        # -- plumbing -------------------------------------------------------
        def log_message(self, fmt, *args):  # noqa: A003 — stdlib name
            log.info("%s - %s", self.address_string(), fmt % args)

        def _send_json(self, status: int, payload: dict, extra: dict | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
            if extra:
                headers.update(extra)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, headers: dict, body: bytes) -> None:
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if "Content-Length" not in headers:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _cors_headers(self, origin: str | None) -> dict:
            allowed = config.admin_origins()
            if "*" in allowed:
                return {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                }
            if origin and origin in allowed:
                return {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                }
            return {}

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length > 0 else b""

        # -- routing ----------------------------------------------------------
        def do_GET(self):  # noqa: N802 — stdlib name
            self._handle("GET")

        def do_POST(self):  # noqa: N802 — stdlib name
            self._handle("POST")

        def do_DELETE(self):  # noqa: N802 — stdlib name
            self._handle("DELETE")

        def do_OPTIONS(self):  # noqa: N802 — stdlib name
            headers = self._cors_headers(self.headers.get("Origin"))
            self.send_response(204)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _handle(self, method: str) -> None:
            started = time.monotonic()
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            try:
                if path == "/health":
                    self._health()
                elif path.startswith("/api/admin/"):
                    self._admin(method, path, query)
                elif path == "/v1/chat/completions" and method == "POST":
                    self._chat()
                elif path == "/v1/models" and method == "GET":
                    self._models()
                else:
                    self._proxy(method)
            except (BrokenPipeError, ConnectionResetError):
                log.info("client disconnected during %s %s", method, path)
            except Exception:  # noqa: BLE001 — never crash the server on a request
                log.exception("unhandled error on %s %s", method, path)
                try:
                    self._send_json(500, {"error": {"message": "internal error", "code": 500}})
                except (BrokenPipeError, ConnectionResetError):
                    pass
            finally:
                log.info(
                    "%s %s -> %.0f ms", method, path, (time.monotonic() - started) * 1000
                )

        def _health(self) -> None:
            try:
                litellm_ok = gateway.litellm.health()
            except Exception:  # noqa: BLE001 — health must never 500
                litellm_ok = False
            try:
                supabase_ok = gateway.supabase.ping()
            except Exception:  # noqa: BLE001 — health must never 500
                supabase_ok = False
            self._send_json(
                200,
                {
                    "status": "ok",
                    "litellm": litellm_ok,
                    "supabase": supabase_ok,
                },
            )

        def _admin(self, method: str, path: str, query: dict) -> None:
            cors = self._cors_headers(self.headers.get("Origin"))
            status, headers, body = gateway.admin.dispatch(
                method, path, query, dict(self.headers), self._read_body()
            )
            headers.update(cors)
            self._send_bytes(status, headers, body)

        def _chat(self) -> None:
            token = gateway._bearer_token(self.headers)
            if not gateway._client_key_valid(token):
                status, headers, body = gateway._unauthorized()
                self._send_bytes(status, headers, body)
                return
            raw = self._read_body()
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(400, {"error": {"message": "invalid JSON body", "code": 400}})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": {"message": "body must be a JSON object", "code": 400}})
                return
            result = gateway.router.handle_chat(payload)
            if result.stream is not None:
                self.send_response(result.status)
                for key, value in result.headers.items():
                    self.send_header(key, value)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                try:
                    for chunk in result.stream:
                        if not chunk:
                            continue
                        self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                        self.wfile.write(chunk)
                        self.wfile.write(b"\r\n")
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    log.info("client disconnected mid-stream")
                return
            self._send_bytes(result.status, result.headers, result.body or b"")

        def _models(self) -> None:
            token = gateway._bearer_token(self.headers)
            if not gateway._client_key_valid(token):
                status, headers, body = gateway._unauthorized()
                self._send_bytes(status, headers, body)
                return
            self._send_json(200, {"object": "list", "data": gateway.models_list()})

        def _proxy(self, method: str) -> None:
            """Transparent reverse proxy to LiteLLM (client auth intact)."""
            parsed = urllib.parse.urlparse(gateway.litellm.base_url)
            conn_cls = (
                http.client.HTTPSConnection
                if parsed.scheme == "https"
                else http.client.HTTPConnection
            )
            conn = conn_cls(
                parsed.hostname or "127.0.0.1",
                parsed.port or (443 if parsed.scheme == "https" else 80),
                timeout=config.request_timeout,
            )
            headers = {
                key: value
                for key, value in self.headers.items()
                if key.lower() not in _HOP_BY_HOP
            }
            body = self._read_body() if method in ("POST", "PUT", "PATCH", "DELETE") else None
            try:
                conn.request(method, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                self.send_response(resp.status)
                for key, value in resp.getheaders():
                    if key.lower() in _HOP_BY_HOP or key.lower() == "content-length":
                        continue
                    self.send_header(key, value)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while True:
                    chunk = resp.read(8192)
                    if not chunk:
                        break
                    self.wfile.write(f"{len(chunk):X}\r\n".encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            finally:
                conn.close()

    return Handler


def serve(gateway: Gateway) -> None:
    """Run the gateway server (blocking)."""
    server = ThreadingHTTPServer(("0.0.0.0", gateway.config.port), make_handler(gateway))
    log.info("gateway listening on 0.0.0.0:%d", gateway.config.port)
    server.serve_forever()
