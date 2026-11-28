"""LiteLLM client — the boundary between the gateway and LiteLLM.

LiteLLM owns execution and translation; the gateway owns auth,
combo expansion, key selection, error classification and the usage
ledger. This module is the only place that speaks HTTP to LiteLLM.

Two kinds of calls:
  * Execution — POST /v1/chat/completions against ONE explicit
    deployment (model_name). The router calls this once per
    attempt; LiteLLM never sees the combo, only the deployment.
    Streaming responses are yielded chunk-by-chunk so the router
    can peek for empty content before relaying anything.
  * Management — key probe (is this central key valid?) and
    deployment registration (POST /model/new) for admin-added keys.
    Both use the master key and never leave the server.

Design note: the router always sends the MASTER key to LiteLLM
for execution calls, after validating the client's central key
itself (see probe_key). That separation is deliberate: a 401 from
LiteLLM during execution then always means an upstream problem,
never "the central key was wrong" — the two failure modes must
never be confused.
"""
from __future__ import annotations

import http.client
import json
import urllib.parse


class LiteLLMError(Exception):
    """LiteLLM could not be reached or returned an unusable response."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class ChatResponse:
    """One attempt's raw response from LiteLLM."""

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
        """Best-effort error message for classification."""
        data = self.json()
        if isinstance(data.get("error"), dict):
            return str(data["error"].get("message", ""))
        if isinstance(data.get("error"), str):
            return data["error"]
        return self.body.decode("utf-8", "replace")[:2000]


class LiteLLMClient:
    def __init__(self, base_url: str, master_key: str, timeout: int = 120) -> None:
        self.base_url = base_url.rstrip("/")
        self.master_key = master_key
        self.timeout = timeout
        parsed = urllib.parse.urlparse(self.base_url)
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._use_https = parsed.scheme == "https"

    # -- low-level --------------------------------------------------------
    def _conn(self) -> http.client.HTTPConnection:
        cls = http.client.HTTPSConnection if self._use_https else http.client.HTTPConnection
        return cls(self._host, self._port, timeout=self.timeout)

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        bearer: str | None = None,
        extra_headers: dict | None = None,
    ) -> ChatResponse:
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        if extra_headers:
            headers.update(extra_headers)
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        conn = self._conn()
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return ChatResponse(resp.status, dict(resp.getheaders()), data)
        except (OSError, http.client.HTTPException) as exc:
            raise LiteLLMError(f"cannot reach LiteLLM at {self.base_url}: {exc}") from exc
        finally:
            conn.close()

    def _stream_request(
        self, method: str, path: str, *, body: dict, bearer: str
    ):
        """Yield (status, headers, chunk-iterator) for a streaming call.

        The caller owns the connection lifecycle: it must exhaust or
        close the iterator. Kept minimal — the router is the only
        streaming caller.
        """
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {bearer}",
            "Accept": "text/event-stream",
        }
        conn = self._conn()
        try:
            conn.request(
                method, path, body=json.dumps(body).encode("utf-8"), headers=headers
            )
            resp = conn.getresponse()
            status, resp_headers = resp.status, dict(resp.getheaders())

            def chunks():
                try:
                    while True:
                        chunk = resp.read(8192)
                        if not chunk:
                            break
                        yield chunk
                finally:
                    resp.close()
                    conn.close()

            return status, resp_headers, chunks()
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise LiteLLMError(f"cannot reach LiteLLM at {self.base_url}: {exc}") from exc

    # -- execution ----------------------------------------------------------
    def chat_completions(
        self, deployment: str, payload: dict, *, stream: bool
    ) -> ChatResponse | tuple[int, dict, object]:
        """Call one deployment. Non-streaming returns a ChatResponse;
        streaming returns (status, headers, chunk-iterator)."""
        body = dict(payload)
        body["model"] = deployment
        if stream:
            body.setdefault("stream_options", {})["include_usage"] = True
            return self._stream_request(
                "POST", "/v1/chat/completions", body=body, bearer=self.master_key
            )
        return self._request(
            "POST", "/v1/chat/completions", body=body, bearer=self.master_key
        )

    # -- management ---------------------------------------------------------
    def probe_key(self, token: str) -> bool:
        """Is this central (virtual) key valid? One cheap GET.

        LiteLLM answers 200 for a valid virtual key or the master
        key, 401 otherwise. Used once per client request (with a
        short in-memory cache in gateway.py) before any routing.
        """
        try:
            resp = self._request("GET", "/v1/models", bearer=token)
        except LiteLLMError:
            return False
        return resp.status == 200

    def list_models(self) -> list[dict]:
        """Deployments LiteLLM knows about (master key)."""
        try:
            resp = self._request("GET", "/v1/models", bearer=self.master_key)
        except LiteLLMError:
            return []
        if resp.status != 200:
            return []
        return resp.json().get("data", []) or []

    def create_deployment(
        self,
        deployment: str,
        *,
        model: str,
        api_key: str,
        api_base: str | None = None,
    ) -> bool:
        """Register a deployment (POST /model/new). Used when the
        admin adds a key: the deployment joins rotation immediately,
        no restart. Returns True on success."""
        params: dict = {"model": model, "api_key": api_key}
        if api_base:
            params["api_base"] = api_base
        try:
            resp = self._request(
                "POST",
                "/model/new",
                body={"model_name": deployment, "litellm_params": params},
                bearer=self.master_key,
            )
        except LiteLLMError:
            return False
        return resp.status in (200, 201)

    def delete_deployment(self, deployment: str) -> bool:
        """Best-effort removal (POST /model/delete)."""
        try:
            resp = self._request(
                "POST",
                "/model/delete",
                body={"model_name": deployment},
                bearer=self.master_key,
            )
        except LiteLLMError:
            return False
        return resp.status in (200, 201)

    def health(self) -> bool:
        try:
            resp = self._request("GET", "/health", bearer=self.master_key)
        except LiteLLMError:
            return False
        return resp.status == 200
