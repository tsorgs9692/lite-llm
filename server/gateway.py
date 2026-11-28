"""Gateway HTTP server — the single front door on $PORT.

One Render free web service exposes exactly one public port, so
this gateway IS the API: it serves the OpenAI-compatible endpoints
directly (no LiteLLM behind it — removed 2026-11-28; the LiteLLM
proxy alone idled over the 512 MB free tier). Routing:

  GET  /health                  gateway health (always 200; the
                                JSON reports Supabase reachability)
  GET  /api/admin/config        PUBLIC: the two values the admin
                                panel needs to sign in (Supabase
                                project URL + anon key). The anon
                                key is public by design — it can
                                only authenticate; RLS denies it
                                every gateway table. No secrets
                                are returned here, ever.
  /api/admin/*                  thin admin backend (in-process,
                                Supabase-JWT admin auth on every
                                call except /api/admin/config)
  POST /v1/chat/completions     router wrapper (two nested loops)
  GET  /v1/models               store-derived list: deployment
                                names of active keys + combo names
  everything else               404 JSON (LiteLLM's /ui and its
                                management APIs no longer exist)

Central-key auth: /v1/* calls take ONE central key — the value of
the LITELLM_MASTER_KEY env var (kept its name so the Render env
contract does not change). It is compared locally with
hmac.compare_digest; there is no probe and no cache, because the
comparison costs nothing. The master key has no other power in
this build: it is simply the one key clients present.

Streaming: chat completions stream with chunked transfer
encoding; the router peeks for content before relaying, so an
empty upstream stream never reaches the client.

Security: never logs prompt/response bodies or full keys.
Only method/path/status/duration are logged.
"""
from __future__ import annotations

import hmac
import json
import logging
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .admin_api import AdminAPI
from .config import Config
from .router import Router
from .store import Store
from .upstream import UpstreamClient

log = logging.getLogger("lite-llm.gateway")

# Largest chat request body the gateway will read (10 MB). A body
# over this is rejected with 413 without being read. This bounds
# the memory an unauthenticated client can make the server
# allocate by claiming a huge Content-Length.
MAX_BODY_BYTES = 10_000_000


class Gateway:
    """Wires the store, router, admin API and upstream client together."""

    def __init__(self, config: Config, store: Store) -> None:
        self.config = config
        self.store = store
        self.upstream = UpstreamClient(timeout=config.request_timeout)
        from .supabase_client import SupabaseClient

        self.supabase = SupabaseClient(
            config.supabase_url or "",
            config.supabase_anon_key or "",
            config.supabase_service_role_key or "",
            # 10 s, not 30: /health pings through this client, and a
            # health check that hangs for 30 s when Supabase is
            # unreachable looks dead to the host. Supabase REST/GoTrue
            # normally answers in <1 s; 10 s is still generous.
            timeout=10,
        )
        self.router = Router(store, self.upstream, config.encryption_key)
        self.admin = AdminAPI(store, self.supabase, config.encryption_key)
        # The central client key: the LITELLM_MASTER_KEY env value.
        # (The name is kept so the Render env contract does not
        # change; in this build it is ONLY a client key.)
        self.master_key = config.litellm_master_key or ""

    # -- central-key auth -------------------------------------------------
    def _bearer_token(self, headers) -> str:
        auth = headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _client_key_valid(self, token: str) -> bool:
        if not token or not self.master_key:
            return False
        return hmac.compare_digest(token, self.master_key)

    def _unauthorized(self) -> tuple[int, dict, bytes]:
        body = json.dumps(
            {"error": {"message": "invalid or missing central API key", "code": 401}}
        ).encode("utf-8")
        return 401, {"Content-Type": "application/json"}, body

    # -- /v1/models ----------------------------------------------------------
    def models_list(self) -> list[dict]:
        """Models clients may request: every active key's deployment
        name, plus every combo name (e.g. "chat")."""
        models: list[dict] = []
        seen: set[str] = set()
        for key in self.store.list_keys(active_only=True):
            deployment = key.get("litellm_deployment")
            if deployment and deployment not in seen:
                models.append(
                    {"id": deployment, "object": "model", "owned_by": "lite-llm"}
                )
                seen.add(deployment)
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
            self._body_too_large = False
            if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                return self._read_chunked_body()
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length > 0 else b""

        def _read_chunked_body(self) -> bytes:
            """Read a chunked request body (some clients stream it).
            Stops at MAX_BODY_BYTES and flags the overrun so the
            caller can reject it instead of acting on a partial body.
            """
            parts: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536).strip()
                try:
                    size = int(line.split(b";")[0], 16)
                except ValueError:
                    return b"".join(parts)
                if size == 0:
                    # Trailing headers, if any, up to the blank line.
                    while True:
                        trailer = self.rfile.readline(65536)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    return b"".join(parts)
                total += size
                if total > MAX_BODY_BYTES:
                    self._body_too_large = True
                    return b"".join(parts)
                parts.append(self.rfile.read(size))
                self.rfile.read(2)  # trailing CRLF after each chunk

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
                elif path == "/api/admin/config" and method == "GET":
                    self._public_config()
                elif path.startswith("/api/admin/"):
                    self._admin(method, path, query)
                elif path == "/v1/chat/completions" and method == "POST":
                    self._chat()
                elif path == "/v1/models" and method == "GET":
                    self._models()
                else:
                    self._send_json(404, {"error": {"message": "not found", "code": 404}})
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
                supabase_ok = gateway.supabase.ping()
            except Exception:  # noqa: BLE001 — health must never 500
                supabase_ok = False
            self._send_json(
                200,
                {
                    "status": "ok",
                    "supabase": supabase_ok,
                },
            )

        def _public_config(self) -> None:
            """Unauthenticated: the two PUBLIC values the admin panel
            needs before it can sign in — the Supabase project URL
            and the anon key. The anon key is public by design (it
            ships inside every Supabase client app); it can only
            authenticate, and RLS denies it all gateway tables.
            No secret is ever returned here: no service-role key,
            no encryption key, no master key."""
            cors = self._cors_headers(self.headers.get("Origin"))
            payload = {
                "supabase_url": config.supabase_url or "",
                "supabase_anon_key": config.supabase_anon_key or "",
            }
            body = json.dumps(payload).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
            }
            headers.update(cors)
            self._send_bytes(200, headers, body)

        def _admin(self, method: str, path: str, query: dict) -> None:
            cors = self._cors_headers(self.headers.get("Origin"))
            status, headers, body = gateway.admin.dispatch(
                method, path, query, dict(self.headers), self._read_body()
            )
            headers.update(cors)
            self._send_bytes(status, headers, body)

        def _chat(self) -> None:
            # Read the body BEFORE the auth check. Responding to a
            # POST without consuming its body leaves the bytes in the
            # socket, and the host's reverse proxy then hangs waiting
            # for the upstream to finish reading — observed live on
            # Render: an unauthenticated POST timed out after 30 s
            # instead of returning 401. A body over the cap is
            # rejected unread (413) and the connection is closed.
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                self._send_json(
                    413, {"error": {"message": "request body too large", "code": 413}}
                )
                return
            raw = self._read_body()
            if getattr(self, "_body_too_large", False):
                self.close_connection = True
                self._send_json(
                    413, {"error": {"message": "request body too large", "code": 413}}
                )
                return
            token = gateway._bearer_token(self.headers)
            if not gateway._client_key_valid(token):
                # Belt and braces for chunked bodies (no
                # Content-Length, so _read_body read nothing):
                # close the connection so the proxy does not wait
                # for the unread body.
                self.close_connection = True
                status, headers, body = gateway._unauthorized()
                self._send_bytes(status, headers, body)
                return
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
                # A GET normally has no body, but if one arrives
                # unread the proxy can hang the same way as _chat.
                self.close_connection = True
                status, headers, body = gateway._unauthorized()
                self._send_bytes(status, headers, body)
                return
            self._send_json(200, {"object": "list", "data": gateway.models_list()})

    return Handler


def make_server(gateway: Gateway) -> ThreadingHTTPServer:
    """Build (but do not start) the gateway HTTP server.

    The supervisor binds $PORT as early as possible — before the
    env-key seeding finishes — so the host's port/health check
    sees an open port immediately. /health answers 200 throughout,
    so a live gateway is never mistaken for a dead one.
    """
    server = ThreadingHTTPServer(("0.0.0.0", gateway.config.port), make_handler(gateway))
    log.info("gateway listening on 0.0.0.0:%d", gateway.config.port)
    return server


def serve(gateway: Gateway) -> None:
    """Run the gateway server (blocking)."""
    make_server(gateway).serve_forever()
