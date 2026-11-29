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
contract does not change), OR a dashboard-generated key from the
central_keys table (migration 003). The master key is compared
locally with hmac.compare_digest; a generated key is looked up by
SHA-256 hash (the full key is never stored). There is no probe and
no cache, because the comparison costs nothing and revocation must
take effect on the next request. The master key has no other power
in this build: it is simply the one key clients present.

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
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import crypto
from .admin_api import AdminAPI, GuestAPI
from .config import Config
from .render_sync import RenderSync
from . import request_context
from .router import Router
from .store import Store, StoreError
from .guest_store import GuestStore, OwnerStore
from .upstream import UpstreamClient, UpstreamError

log = logging.getLogger("lite-llm.gateway")

UTC = timezone.utc

# Largest chat request body the gateway will read (10 MB). A body
# over this is rejected with 413 without being read. This bounds
# the memory an unauthenticated client can make the server
# allocate by claiming a huge Content-Length.
MAX_BODY_BYTES = 10_000_000

# Largest number of chat completions in flight at once (16).
# ThreadingHTTPServer spawns a thread per connection and each
# chat handler can hold up to a 10 MB request body, so unbounded
# concurrency is an OOM vector on the 512 MB free tier: 16 in
# flight bounds that to ~160 MB worst case. The 17th concurrent
# chat gets an immediate 503 + Retry-After instead of being read.
# One owner + AntiGravity never comes close to 16 at once.
MAX_CONCURRENT_CHATS = 16

# How long a /health Supabase ping result is reused (seconds).
# The ping is a PostgREST round-trip; a flood of health checks
# must not become a flood of Supabase calls. 5 s of staleness on
# a liveness flag is harmless.
HEALTH_CACHE_S = 5


class _BadRequest(Exception):
    """Malformed request framing (e.g. a non-numeric
    Content-Length) — answer 400, not 500."""


def _content_length(headers) -> int:
    """Parse Content-Length, raising _BadRequest when it is
    malformed or negative (a client error, not a server error)."""
    raw = headers.get("Content-Length")
    if raw is None:
        return 0
    try:
        value = int(raw)
    except ValueError as exc:
        raise _BadRequest(f"invalid Content-Length: {raw!r}") from exc
    if value < 0:
        raise _BadRequest(f"invalid Content-Length: {raw!r}")
    return value


class Gateway:
    """Wires the store, router, admin API and upstream client together."""

    def __init__(self, config: Config, store: Store) -> None:
        self.config = config
        self.store = store
        self.owner_store = OwnerStore(store)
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
        self.router = Router(self.owner_store, self.upstream, config.encryption_key)
        # Dashboard -> Render env-var mirror (server/render_sync.py).
        # Always constructed; enabled is False without a token, and
        # the admin panel reports that state instead of failing.
        self.render_sync = RenderSync(
            config.render_api_key or "",
            config.render_service_id,
            base_url=config.render_api_base,
        )
        self.admin = AdminAPI(
            self.owner_store, self.supabase, config.encryption_key, render_sync=self.render_sync
        )
        # The central client key: the LITELLM_MASTER_KEY env value.
        # (The name is kept so the Render env contract does not
        # change; in this build it is ONLY a client key.)
        self.master_key = config.litellm_master_key or ""
        # Concurrency guard for /v1/chat/completions (see
        # MAX_CONCURRENT_CHATS) and the /health ping cache.
        self._chat_semaphore = threading.Semaphore(MAX_CONCURRENT_CHATS)
        self._health_cache: tuple[float, bool] = (0.0, False)

    # -- central-key auth -------------------------------------------------
    def _bearer_token(self, headers) -> str:
        auth = headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _client_principal(self, token: str) -> dict | None:
        if not token:
            return None
        # 1) The master key (Render env) — unchanged, break-glass.
        if self.master_key and hmac.compare_digest(token, self.master_key):
            return {"scope": "owner"}
        # 2) A dashboard-generated central key (migration 003). The
        #    store lookup is by SHA-256 hash — the full key is never
        #    stored, and the hash is what the admin API saved at
        #    creation. If the table does not exist yet (migration 003
        #    not run), the lookup raises StoreError and the key is
        #    simply rejected — the master key above keeps working.
        try:
            row = self.store.find_central_key_by_hash(crypto.sha256_hex(token))
        except StoreError as exc:
            log.debug("central-keys lookup failed: %s", exc)
            return None
        if row is None:
            return None
        expires_at = row.get("expires_at")
        if expires_at:
            try:
                if datetime.fromisoformat(str(expires_at)) <= datetime.now(UTC):
                    return None
            except ValueError:
                return None
        guest_id = row.get("owner_user_id")
        if guest_id:
            try:
                guest = self.store.get_guest(str(guest_id))
            except StoreError:
                return None
            if not guest or not guest.get("is_active"):
                return None
        # Best-effort use stamp: a failed touch never fails the request.
        try:
            self.store.touch_central_key(str(row["id"]))
        except StoreError as exc:
            log.debug("central key touch failed: %s", exc)
        return {"scope": "guest", "user_id": str(guest_id)} if guest_id else {"scope": "owner"}

    def _client_key_valid(self, token: str) -> bool:
        """Compatibility helper for existing auth checks and tests."""
        return self._client_principal(token) is not None

    def _unauthorized(self) -> tuple[int, dict, bytes]:
        body = json.dumps(
            {"error": {"message": "invalid or missing central API key", "code": 401}}
        ).encode("utf-8")
        return 401, {"Content-Type": "application/json"}, body

    # -- /v1/models ----------------------------------------------------------
    def models_list(self, store=None) -> list[dict]:
        """Models a central-key client may request — see
        server/models.py. The old list returned deployment ids
        (or-1, nvidia, gemini) that the router could never resolve
        (404); it now returns only requestable ids, the fallback
        chain first."""
        from .models import build_models_list

        return build_models_list(store or self.owner_store)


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
            self._response_started = True
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, headers: dict, body: bytes) -> None:
            self._response_started = True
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
            length = _content_length(self.headers)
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
            # Per-request: set by _send_json/_send_bytes/the stream
            # branch the moment response bytes start. A reset that
            # arrives BEFORE any response started may have come from
            # INSIDE the handler (an upstream/store client raising
            # http.client.RemoteDisconnected, which subclasses
            # ConnectionResetError) — it must not be mistaken for a
            # client that went away.
            self._response_started = False
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            trace_token = request_context.request_id.set(
                str(uuid.uuid4()) if path == "/v1/chat/completions" else None)
            try:
                if path == "/health":
                    self._health()
                elif path == "/api/admin/config" and method == "GET":
                    self._public_config()
                elif path.startswith("/api/admin/"):
                    self._admin(method, path, query)
                elif path.startswith("/api/guest/"):
                    self._guest(method, path, query)
                elif path == "/v1/chat/completions" and method == "POST":
                    self._chat()
                elif path == "/v1/models" and method == "GET":
                    self._models()
                else:
                    self._send_json(404, {"error": {"message": "not found", "code": 404}})
            except (BrokenPipeError, ConnectionResetError):
                if self._response_started:
                    # The client went away while the response was
                    # being written — nothing left to send to.
                    log.info("client disconnected during %s %s", method, path)
                else:
                    # No response bytes went out yet, so this reset
                    # may be handler logic, not the client: try a
                    # 500. If the client is really gone the write
                    # fails silently (same as before); if it was
                    # handler logic the client gets a proper 500
                    # instead of a dropped connection.
                    try:
                        self._send_json(
                            500, {"error": {"message": "internal error", "code": 500}}
                        )
                    except (BrokenPipeError, ConnectionResetError):
                        log.info("client disconnected during %s %s", method, path)
                    else:
                        log.exception(
                            "handler error on %s %s (answered 500)", method, path
                        )
            except _BadRequest as exc:
                log.info("bad request on %s %s: %s", method, path, exc)
                try:
                    self._send_json(
                        400, {"error": {"message": str(exc), "code": 400}}
                    )
                except (BrokenPipeError, ConnectionResetError):
                    pass
            except Exception:  # noqa: BLE001 — never crash the server on a request
                log.exception("unhandled error on %s %s", method, path)
                if not self._response_started:
                    # A 500 is only possible before the response
                    # started; mid-stream it would write a second
                    # status line into the chunked body.
                    try:
                        self._send_json(500, {"error": {"message": "internal error", "code": 500}})
                    except (BrokenPipeError, ConnectionResetError):
                        pass
            finally:
                request_context.request_id.reset(trace_token)
                log.info(
                    "%s %s -> %.0f ms", method, path, (time.monotonic() - started) * 1000
                )

        def _health(self) -> None:
            now = time.monotonic()
            cached_at, cached_ok = gateway._health_cache
            if now - cached_at < HEALTH_CACHE_S:
                supabase_ok = cached_ok
            else:
                try:
                    supabase_ok = gateway.supabase.ping()
                except Exception:  # noqa: BLE001 — health must never 500
                    supabase_ok = False
                gateway._health_cache = (now, supabase_ok)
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
                # Non-secret capability flag: the panel shows a
                # "Render sync needs RENDER_API_KEY" note when off.
                "render_sync_enabled": gateway.render_sync.enabled,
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

        def _guest(self, method: str, path: str, query: dict) -> None:
            cors = self._cors_headers(self.headers.get("Origin"))
            bearer = gateway._bearer_token(self.headers)
            user = gateway.supabase.verify_user(bearer) if bearer else None
            if not user:
                self._send_json(401, {"error": {"message": "invalid or expired token", "code": 401}}, cors)
                return
            try:
                scoped = GuestStore(gateway.store, str(user["id"]))
                personal = GuestAPI(scoped, gateway.store, gateway.supabase, config.encryption_key)
                status, headers, body = personal.dispatch(
                    method, path, query, dict(self.headers), self._read_body())
            except StoreError:
                self._send_json(503, {"error": {"message": "personal workspace unavailable", "code": 503}}, cors)
                return
            headers.update(cors)
            self._send_bytes(status, headers, body)

        def _chat(self) -> None:
            """Concurrency guard around _chat_inner: at most
            MAX_CONCURRENT_CHATS in flight; the rest get an
            immediate 503 + Retry-After instead of a thread and a
            10 MB body buffer each (the OOM vector on the 512 MB
            free tier)."""
            if not gateway._chat_semaphore.acquire(blocking=False):
                self.close_connection = True
                self._send_json(
                    503,
                    {"error": {"message": "gateway busy, retry shortly", "code": 503}},
                    extra={"Retry-After": "5"},
                )
                return
            try:
                self._chat_inner()
            finally:
                gateway._chat_semaphore.release()

        def _chat_inner(self) -> None:
            # Read the body BEFORE the auth check. Responding to a
            # POST without consuming its body leaves the bytes in the
            # socket, and the host's reverse proxy then hangs waiting
            # for the upstream to finish reading — observed live on
            # Render: an unauthenticated POST timed out after 30 s
            # instead of returning 401. A body over the cap is
            # rejected unread (413) and the connection is closed.
            length = _content_length(self.headers)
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
            principal = gateway._client_principal(token)
            if not principal:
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
            router = gateway.router if principal["scope"] == "owner" else Router(
                GuestStore(gateway.store, principal["user_id"]),
                gateway.upstream, config.encryption_key)
            result = router.handle_chat(payload)
            if result.stream is not None:
                self._response_started = True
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
                except UpstreamError as exc:
                    # Upstream dropped mid-stream: end the chunked
                    # body cleanly so the client sees a well-formed
                    # (short) stream instead of a hung connection.
                    # Fallback cannot run mid-stream — headers and
                    # first chunks already went out.
                    log.warning("upstream dropped mid-stream: %s", exc)
                    try:
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                return
            self._send_bytes(result.status, result.headers, result.body or b"")

        def _models(self) -> None:
            token = gateway._bearer_token(self.headers)
            principal = gateway._client_principal(token)
            if not principal:
                # A GET normally has no body, but if one arrives
                # unread the proxy can hang the same way as _chat.
                self.close_connection = True
                status, headers, body = gateway._unauthorized()
                self._send_bytes(status, headers, body)
                return
            store = gateway.owner_store if principal["scope"] == "owner" else GuestStore(
                gateway.store, principal["user_id"])
            self._send_json(200, {"object": "list", "data": gateway.models_list(store)})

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
