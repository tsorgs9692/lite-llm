"""Direct upstream client — calls providers' OpenAI-compatible APIs.

This module REPLACES LiteLLM (removed 2026-11-28: the LiteLLM proxy
idles at ~533 MB with no DB and ~586 MB with Postgres — over the
512 MB Render free tier — while this stdlib client costs a few MB).
The router owns fallback/keys/locks/quota; this module owns only the
HTTP call to one provider with one key. It knows nothing about
combos, locks or the store.

Providers are OpenAI-compatible at their chat-completions endpoint:
OpenRouter and NVIDIA NIM natively; Gemini via its OpenAI-compat
base (``.../v1beta/openai/``) with a Bearer key; xAI natively;
custom providers at their own base URL. The base URL, bare model
id and auth style come from ``providers.resolve_chat_endpoint`` —
this module just POSTs.

stdlib only (http.client). No new dependency.
"""
from __future__ import annotations

import http.client
import json
import ssl
import urllib.parse


class UpstreamError(Exception):
    """The provider could not be reached or the call failed at the
    transport level (connect error, DNS, timeout, dropped stream).

    Deliberately separate from an HTTP error response: a 429/500
    arrives as a ChatResponse with a status, a network failure
    arrives as this exception. The router treats both as a
    per-key transient failure (30 s lock, move to the next key) —
    see error_rules: unmatched 5xx/timeout/network -> transient.
    """


# Largest non-streaming upstream body the gateway will buffer
# (10 MB). Chat completions are bounded by max_tokens and are
# kilobytes in practice; a body past this cap is truncated (the
# JSON then fails to parse and the router treats it as an empty
# 200 and falls back) instead of letting one pathological
# upstream response exhaust the 512 MB Render free tier.
MAX_BODY_BYTES = 10_000_000


class ChatResponse:
    """One non-streaming upstream answer."""

    def __init__(self, status: int, headers: dict, body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.body = body

    def json(self) -> dict:
        try:
            parsed = json.loads(self.body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}

    def error_text(self) -> str:
        """Best human-readable error line from an error body."""
        data = self.json()
        err = data.get("error")
        if isinstance(err, dict):
            return str(err.get("message") or err)
        if isinstance(err, str):
            return err
        return self.body.decode("utf-8", "replace")[:500]


class UpstreamClient:
    """One shared client for all upstream chat-completion calls."""

    def __init__(self, timeout: int = 120) -> None:
        self.timeout = timeout

    # -- public ---------------------------------------------------------
    def chat_completions(
        self,
        *,
        deployment: str,
        provider: str,
        model: str,
        api_key: str,
        api_base: str,
        auth_header: str = "bearer",
        payload: dict,
        stream: bool = False,
    ) -> ChatResponse | tuple[int, dict, object]:
        """POST /chat/completions to one provider with one key.

        ``model`` is the BARE model id for that provider (no provider
        prefix); ``payload`` is the client's body, with its ``model``
        field replaced by it. ``deployment`` is only a label for logs
        and tests — it is never sent upstream.

        Non-streaming returns a ChatResponse. Streaming returns
        (status, headers, chunk-iterator); the caller must consume
        the iterator (or close it) so the connection is released.
        A transport failure raises UpstreamError.
        """
        body = dict(payload)
        body["model"] = model
        data = json.dumps(body).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json" if not stream else "text/event-stream",
        }
        if auth_header == "bearer":
            headers["Authorization"] = f"Bearer {api_key}"
        else:  # e.g. x-goog-api-key for providers that need it
            headers[auth_header] = api_key
        if provider == "openrouter":
            # Identifies the client on OpenRouter; harmless elsewhere.
            headers["HTTP-Referer"] = "https://github.com/tsorgs9692/lite-llm"
            headers["X-Title"] = "lite-llm private gateway"
        try:
            conn = self._connect(api_base)
            conn.request(
                "POST", self._path(api_base) + "/chat/completions",
                body=data, headers=headers,
            )
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise UpstreamError(
                f"{provider}/{deployment}: upstream unreachable: {exc}"
            ) from exc
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if not stream:
            try:
                raw = resp.read(MAX_BODY_BYTES)
            except (OSError, http.client.HTTPException) as exc:
                conn.close()
                raise UpstreamError(
                    f"{provider}/{deployment}: read failed: {exc}"
                ) from exc
            conn.close()
            return ChatResponse(status, resp_headers, raw)
        return status, resp_headers, self._stream_chunks(conn, resp, provider, deployment)

    # -- internals ------------------------------------------------------
    def _connect(self, api_base: str) -> http.client.HTTPConnection:
        parsed = urllib.parse.urlparse(api_base)
        if parsed.scheme != "https":
            raise UpstreamError(f"upstream base must be https: {api_base}")
        if not parsed.hostname:
            raise UpstreamError(f"upstream base has no host: {api_base}")
        ctx = ssl.create_default_context()
        port = parsed.port or 443
        return http.client.HTTPSConnection(
            parsed.hostname, port, timeout=self.timeout, context=ctx
        )

    @staticmethod
    def _path(api_base: str) -> str:
        return urllib.parse.urlparse(api_base).path.rstrip("/")

    @staticmethod
    def _stream_chunks(conn, resp, provider: str, deployment: str):
        """Yield raw SSE bytes; a mid-stream drop is an UpstreamError
        (the router treats it as a transient per-key failure)."""
        try:
            while True:
                chunk = resp.read(8192)
                if not chunk:
                    break
                yield chunk
        except (OSError, http.client.HTTPException) as exc:
            raise UpstreamError(
                f"{provider}/{deployment}: stream dropped: {exc}"
            ) from exc
        finally:
            conn.close()
