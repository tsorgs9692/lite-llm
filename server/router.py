"""Router wrapper — the 9Router fallback engine, calling providers
directly (server/upstream.py).

The router owns everything the upstream API cannot express
(docs/fallback-design.md):

  * Two nested loops — inner: ALL keys for one provider, in order;
    outer: the combo (fallback chain) advances only when the inner
    loop is exhausted.
  * Key selection — fill-first by default (lowest priority healthy
    key absorbs everything); round-robin opt-in, sticky limit 3.
  * The error-classification table (server/error_rules.py): 429
    exponential backoff, 401/402/403/404 fixed 2 min, unmatched
    5xx/timeout/network 30 s transient, request-scoped 4xx NEVER
    cools.
  * HTTP 200 with empty content triggers fallback (stream peeked
    with a 45 s deadline; nothing is relayed to the client until
    real content is seen).
  * Per-model locks in Supabase (never in memory).
  * Self-counted per-key daily quota (usage_history, UTC day).

Request flow (see ARCHITECTURE.md for the diagram):
  client -> gateway (/v1/chat/completions) -> Router.handle_chat()
    -> resolve combo -> outer loop (steps) -> inner loop (keys)
    -> upstream per attempt (decrypted key, provider's own API)
    -> classify / lock / record usage -> success or next attempt

The router decrypts each key itself (AES-256-GCM, ENCRYPTION_KEY)
and passes the plaintext only to the upstream call — the key is
never logged and never leaves the server.

All durable state lives in the Store (Supabase). The only
in-process state is the hook registry and short-lived request
locals. A Render restart loses nothing.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import hooks as request_hooks
from .discovery import NVIDIA_FREE_CHAT_CANDIDATES
from . import crypto
from . import request_context
from .error_rules import (
    Classification,
    classify,
    is_daily_cap_error,
)
from .locks import backoff_ms, format_retry_after, is_locked, lock_duration_ms, lock_until
from .providers import (
    GEMINI_FREE_CHAT_MODELS,
    GEMINI_MODEL_RPM_LIMITS,
    PROVIDERS,
    resolve_chat_endpoint,
)
from .rate_limits import GEMINI_RPM_GATE
from .quota import is_exhausted, utc_today
from .store import Store, StoreError, utc_today as store_utc_today
from .upstream import ChatResponse, UpstreamClient, UpstreamError

log = logging.getLogger("lite-llm.router")

UTC = timezone.utc
EMPTY_PEEK_DEADLINE_S = 45.0
ESTIMATE_BUFFER_TOKENS = 2000
COMBO_STRATEGIES = ("fallback", "round-robin")
# Strategies named in the schema but deferred to phase 2.
DEFERRED_STRATEGIES = ("smart", "fusion")


@dataclass
class ChatResult:
    """What the gateway sends back to the client."""

    status: int
    headers: dict = field(default_factory=dict)
    body: bytes | None = None
    stream: object | None = None  # iterator of bytes (SSE), when streaming


@dataclass
class _AttemptOutcome:
    """One attempt's classified result (internal)."""

    kind: str  # "success" | "fallback" | "request_scoped" | "provider_exhausted"
    response: ChatResponse | None = None
    classification: Classification | None = None
    error_text: str = ""
    status: int = 0


class Router:
    def __init__(
        self,
        store: Store,
        upstream: UpstreamClient,
        encryption_key: bytes,
        *,
        default_combo: str = "chat",
    ) -> None:
        self.store = store
        self.upstream = upstream
        self.encryption_key = encryption_key
        self.default_combo = default_combo

    # -- public entry point ----------------------------------------------
    def handle_chat(self, payload: dict) -> ChatResult:
        """Route one POST /v1/chat/completions request."""
        if not isinstance(payload.get("messages"), list) or not payload["messages"]:
            return self._error(400, "messages must be a non-empty list")
        model = str(payload.get("model") or self.default_combo)
        stream = bool(payload.get("stream"))

        combo = self._resolve_combo(model)
        if combo is None:
            available = [c["name"] for c in self.store.list_combos()]
            return self._error(
                404,
                f"unknown model or combo: {model!r} (available: {', '.join(available) or 'none'})",
            )
        strategy = str(combo.get("strategy") or "fallback")
        if strategy in DEFERRED_STRATEGIES:
            return self._error(
                501,
                f"combo strategy {strategy!r} is a phase-2 extension point "
                "(see ARCHITECTURE.md); use 'fallback' or 'round-robin'",
            )
        if strategy not in COMBO_STRATEGIES:
            strategy = "fallback"

        # Hooks run once, on the final body before dispatch (RTK etc.).
        body = request_hooks.apply_hooks(dict(payload))
        steps = list(combo.get("steps") or [])
        if strategy == "round-robin":
            steps = self._rotate_combo(combo["name"], steps)
        return self._run_combo(combo, steps, body, stream)

    # -- combo resolution --------------------------------------------------
    def _resolve_combo(self, model: str) -> dict | None:
        combo = self.store.get_combo(model)
        if combo is not None:
            return combo
        if "/" in model:
            # A provider/model string is a one-step combo.
            return {"name": model, "steps": [model], "strategy": "fallback"}
        return None

    @staticmethod
    def _split_step(step: str) -> tuple[str, str]:
        provider, _, model = str(step).partition("/")
        return provider, model

    def _rotate_combo(self, name: str, steps: list[str]) -> list[str]:
        """Round-robin combo: rotate the starting index, sticky 1
        request per index. Rotation state lives in admin_settings
        (durable), not in memory."""
        if len(steps) <= 1:
            return steps
        settings = self.store.get_setting("combo_rotation") or {}
        if not isinstance(settings, dict):
            settings = {}
        state = settings.get(name) or {"index": 0, "uses": 0}
        index = int(state.get("index", 0)) % len(steps)
        uses = int(state.get("uses", 0)) + 1
        # This request uses the CURRENT index; the stored index
        # advances only once the sticky limit is reached.
        if uses >= 1:  # sticky limit 1 per 9Router comboStickyRoundRobinLimit
            next_index, next_uses = (index + 1) % len(steps), 0
        else:
            next_index, next_uses = index, uses
        settings[name] = {"index": next_index, "uses": next_uses}
        self._best_effort(
            "set_setting",
            lambda: self.store.set_setting("combo_rotation", settings),
        )
        return steps[index:] + steps[:index]

    # -- outer loop ---------------------------------------------------------
    def _run_combo(
        self, combo: dict, steps: list[str], body: dict, stream: bool
    ) -> ChatResult:
        settings = self.store.list_settings()
        paid = settings.get("paid_fallback_enabled") or {}
        grok_enabled = bool(isinstance(paid, dict) and paid.get("grok"))
        first_request_scoped: ChatResult | None = None
        last_error = "all providers failed"

        for step in steps:
            provider, model = self._split_step(step)
            if provider == "xai" and not grok_enabled:
                log.info("skipping paid step %s (paid fallback is off)", step)
                continue
            result = self._run_provider(provider, model, body, stream)
            if result.kind == "success":
                return self._success_result(result)
            if result.kind == "request_scoped":
                # Advance the combo; keep the FIRST such response to
                # return verbatim if every step fails this way.
                if first_request_scoped is None and result.response is not None:
                    first_request_scoped = ChatResult(
                        status=result.status,
                        body=result.response.body,
                        headers={"Content-Type": "application/json"},
                    )
                last_error = result.error_text or last_error
                continue
            if result.kind == "provider_exhausted":
                last_error = result.error_text or last_error
                continue
            # "fallback": inner loop exhausted with fallback-eligible
            # errors; the outer loop moves on.
            last_error = result.error_text or last_error

        if first_request_scoped is not None:
            return first_request_scoped
        retry_after = self._earliest_retry_after()
        message = f"all fallbacks exhausted: {last_error}"
        if retry_after is not None:
            message += f" (reset after {format_retry_after(retry_after)})"
            return self._error(
                503, message, headers={"Retry-After": str(self._retry_after_seconds(retry_after))}
            )
        return self._error(503, message)

    def _earliest_retry_after(self) -> datetime | None:
        earliest = None
        now = datetime.now(UTC)
        try:
            locks = self.store.list_locks()
        except StoreError as exc:
            # Fail open: without lock data there is no Retry-After
            # to report; the 503 still goes out.
            log.warning("bookkeeping earliest-retry-after failed: %s", exc)
            return None
        for lock in locks:
            until = lock.get("locked_until")
            if not until:
                continue
            if isinstance(until, str):
                until = datetime.fromisoformat(until.replace("Z", "+00:00"))
            if until > now and (earliest is None or until < earliest):
                earliest = until
        return earliest

    @staticmethod
    def _retry_after_seconds(until: datetime) -> int:
        return max(0, int((until - datetime.now(UTC)).total_seconds()))

    # -- inner loop ---------------------------------------------------------
    def _run_provider(
        self, provider: str, model: str, body: dict, stream: bool
    ) -> _AttemptOutcome:
        keys = self._healthy_keys(provider, model)
        if not keys:
            return _AttemptOutcome(
                kind="provider_exhausted",
                error_text=f"no healthy keys for provider {provider!r} (all locked, exhausted or missing)",
            )
        strategy = self._provider_strategy(provider)
        ordered = self._order_keys(provider, keys, strategy)
        if provider == "gemini" and model in GEMINI_MODEL_RPM_LIMITS:
            scope = getattr(self.store, "user_id", None) or "owner"
            allowed, retry_after = GEMINI_RPM_GATE.acquire(
                str(scope), model, GEMINI_MODEL_RPM_LIMITS[model]
            )
            if not allowed:
                return _AttemptOutcome(
                    kind="provider_exhausted",
                    error_text=(f"Gemini {model} workspace guardrail reached; "
                                f"retry after {retry_after}s"),
                )
        last_outcome: _AttemptOutcome | None = None
        for key in ordered:
            outcome = self._attempt(provider, model, key, body, stream)
            if outcome.kind == "success":
                return outcome
            last_outcome = outcome
            if outcome.kind == "request_scoped":
                # Do NOT cool the key; stop the inner loop immediately
                # (the combo layer advances to the next model).
                return outcome
            # Fallback-eligible: try the next key for this provider.
        return last_outcome or _AttemptOutcome(
            kind="provider_exhausted", error_text=f"all {provider} keys failed"
        )

    def _provider_strategy(self, provider: str) -> str:
        settings = self.store.list_settings()
        strategies = settings.get("provider_strategies") or {}
        if isinstance(strategies, dict):
            return str(strategies.get(provider, "fill-first"))
        fallback = settings.get("fallback_strategy") or {}
        if isinstance(fallback, dict):
            return str(fallback.get("default", "fill-first"))
        return "fill-first"

    def _healthy_keys(self, provider: str, model: str) -> list[dict]:
        """Keys for (provider, model) that are usable right now:
        active, not model-locked, not daily-exhausted."""
        today = utc_today()
        locks = {
            (lock.get("provider"), lock.get("model"), lock.get("provider_key_id")): lock
            for lock in self.store.list_locks()
        }
        healthy = []
        for key in self.store.list_keys(provider=provider, active_only=True):
            if provider == "gemini" and model not in GEMINI_FREE_CHAT_MODELS:
                continue
            if provider == "openrouter" and not model.endswith(":free"):
                continue
            key_model = key.get("model")
            if provider == "nvidia_nim":
                # The owner can select curated NVIDIA free-chat candidates
                # from a client and test them there. Keep the key scoped to
                # the refreshed discovery list; an untested candidate is
                # requestable but is never reported as confirmed working.
                if model not in NVIDIA_FREE_CHAT_CANDIDATES:
                    continue
                if key_model != model and (
                    (key.get("models_status") or "") != "verified" or
                    model not in (key.get("discovered_models") or [])
                ):
                    continue
            else:
                if provider in ("gemini", "openrouter"):
                    probes = (key.get("meta") or {}).get("model_probes") or {}
                    if (probes.get(model) or {}).get("status") != "working":
                        continue
                if key_model and key_model != model:
                    # Discovered extras are requestable only after a real chat
                    # probe returned non-empty text on this exact key/model.
                    probes = (key.get("meta") or {}).get("model_probes") or {}
                    if ((key.get("models_status") or "") != "verified" or
                            model not in (key.get("discovered_models") or []) or
                            (probes.get(model) or {}).get("status") != "working"):
                        continue
            lock = locks.get((provider, model, key.get("id")))
            if lock and is_locked(lock.get("locked_until")):
                continue
            used = self.store.daily_used(str(key["id"]), today)
            if is_exhausted(used, key.get("daily_limit")):
                continue
            healthy.append(key)
        return healthy

    def _order_keys(self, provider: str, keys: list[dict], strategy: str) -> list[dict]:
        if strategy == "round-robin":
            return self._round_robin_order(keys)
        # fill-first (default): lowest priority number wins, every time.
        return sorted(keys, key=lambda k: (k.get("priority", 999), str(k.get("id"))))

    @staticmethod
    def _round_robin_order(keys: list[dict]) -> list[dict]:
        """Sticky round-robin (9Router §3.2): the most-recently-used
        key stays while its consecutive_use_count < sticky limit (3);
        otherwise the least-recently-used key goes first."""
        sticky = 3
        ordered = sorted(
            keys,
            key=lambda k: str(k.get("last_used_at") or ""),
            reverse=True,
        )
        if not ordered:
            return ordered
        mru = ordered[0]
        if (mru.get("consecutive_use_count") or 0) < sticky:
            return ordered
        return ordered[1:] + [mru] if len(ordered) > 1 else ordered

    # -- one attempt ---------------------------------------------------------
    def _attempt(
        self, provider: str, model: str, key: dict, body: dict, stream: bool
    ) -> _AttemptOutcome:
        request_context.attempt_started.set(time.monotonic())
        deployment = key.get("litellm_deployment")
        if not deployment:
            return _AttemptOutcome(
                kind="provider_exhausted",
                error_text=f"key {key.get('label')} has no deployment name registered",
            )
        # The router decrypts the key itself now (LiteLLM used to hold
        # it). A row whose ciphertext cannot be decrypted is dead —
        # skip the provider without burning a request on it.
        try:
            api_key = crypto.decrypt_key(key["encrypted_key"], self.encryption_key)
        except crypto.DecryptError:
            return _AttemptOutcome(
                kind="provider_exhausted",
                error_text=(
                    f"key {key.get('label')} cannot be decrypted — "
                    "re-add it in the admin panel"
                ),
            )
        try:
            api_base, bare_model, auth_header = resolve_chat_endpoint(
                provider, model, key.get("meta") or {}
            )
        except ValueError as exc:
            return _AttemptOutcome(kind="provider_exhausted", error_text=str(exc))
        try:
            if stream:
                status, _headers, chunks = self.upstream.chat_completions(
                    deployment=deployment, provider=provider, model=bare_model,
                    api_key=api_key, api_base=api_base, auth_header=auth_header,
                    payload=body, stream=True,
                )
                return self._handle_stream_attempt(provider, model, key, body, status, chunks)
            response = self.upstream.chat_completions(
                deployment=deployment, provider=provider, model=bare_model,
                api_key=api_key, api_base=api_base, auth_header=auth_header,
                payload=body, stream=False,
            )
            assert isinstance(response, ChatResponse)
            return self._handle_json_attempt(provider, model, key, body, response)
        except UpstreamError as exc:
            # The provider could not be reached at all (connect error,
            # DNS, timeout, dropped stream): a per-key transient
            # failure. Record it, lock this (provider, model, key)
            # for 30 s, and move to the NEXT key — never retry the
            # same key for this request. This is the core rule: ANY
            # failure switches keys; the answer still comes back as
            # long as any key works.
            log.error("upstream unreachable during %s attempt: %s", provider, exc)
            classification = Classification(
                action="transient", cooldown_ms=30_000, reason="upstream unreachable"
            )
            self._record_failure(
                provider, model, key, body, 504, str(exc),
                classification=classification, error_type="upstream",
            )
            self._apply_lock_only(
                provider, model, key, 30_000, "upstream unreachable",
                backoff_level=None,
            )
            return _AttemptOutcome(
                kind="fallback",
                error_text=f"upstream unreachable: {exc}",
                status=504,
                classification=classification,
            )

    def _handle_json_attempt(
        self, provider: str, model: str, key: dict, body: dict, response: ChatResponse
    ) -> _AttemptOutcome:
        error_text = response.error_text() if response.status != 200 else ""
        if response.status == 200:
            data = response.json()
            if not _has_usable_content(data):
                # HTTP 200 with zero usable content: fallback trigger.
                # Same as the streaming empty-200: a 30 s transient
                # lock on this (provider, model, key) triple.
                self._record_failure(
                    provider, model, key, body, response.status,
                    "empty 200 response (no usable content)", classification=None,
                    error_type="upstream",
                )
                self._apply_lock_only(
                    provider, model, key, 30_000, "empty 200 response",
                    backoff_level=None,
                )
                return _AttemptOutcome(
                    kind="fallback",
                    error_text="upstream returned an empty 200 response",
                    status=200,
                    classification=Classification(
                        action="transient", cooldown_ms=30_000, reason="empty 200"
                    ),
                )
            self._record_success(provider, model, key, body, response)
            return _AttemptOutcome(kind="success", response=response, status=200)

        classification = classify(response.status, error_text)
        if classification.action == "request_scoped":
            self._record_failure(
                provider, model, key, body, response.status, error_text,
                classification=classification, error_type=None,
            )
            return _AttemptOutcome(
                kind="request_scoped",
                response=response,
                status=response.status,
                classification=classification,
                error_text=error_text,
            )
        self._apply_failure(provider, model, key, body, response, classification, error_text)
        return _AttemptOutcome(
            kind="fallback",
            status=response.status,
            classification=classification,
            error_text=error_text,
        )

    def _handle_stream_attempt(
        self, provider: str, model: str, key: dict, body: dict,
        status: int, chunks,
    ) -> _AttemptOutcome:
        if status != 200:
            # Upstream error on a streaming call: drain the body for
            # the error text, then classify like a JSON attempt.
            raw = b"".join(chunks)
            response = ChatResponse(status, {}, raw)
            error_text = response.error_text()
            classification = classify(status, error_text)
            if classification.action == "request_scoped":
                self._record_failure(
                    provider, model, key, body, status, error_text,
                    classification=classification, error_type=None,
                )
                return _AttemptOutcome(
                    kind="request_scoped", response=response, status=status,
                    classification=classification, error_text=error_text,
                )
            self._apply_failure(provider, model, key, body, response, classification, error_text)
            return _AttemptOutcome(
                kind="fallback", status=status,
                classification=classification, error_text=error_text,
            )

        # Peek: buffer chunks until real content is seen, the stream
        # ends, or the 45 s deadline passes. NOTHING is relayed to
        # the client before the peek succeeds — an empty stream must
        # fall back silently instead of sending the client an empty 200.
        buffered: list[bytes] = []
        seen_content = False
        usage: dict | None = None
        deadline = time.monotonic() + EMPTY_PEEK_DEADLINE_S
        try:
            for chunk in chunks:
                buffered.append(chunk)
                content, chunk_usage = _scan_sse_chunk(chunk)
                if chunk_usage:
                    usage = chunk_usage
                if content:
                    seen_content = True
                    break
                if time.monotonic() > deadline:
                    break
        except UpstreamError as exc:
            # The stream dropped mid-peek: same rule as a connect
            # failure — record it, lock this key 30 s, fall back to
            # the next key. The client saw nothing yet, so the
            # fallback is silent.
            log.error("upstream stream broke during %s attempt: %s", provider, exc)
            classification = Classification(
                action="transient", cooldown_ms=30_000, reason="upstream unreachable"
            )
            self._record_failure(
                provider, model, key, body, 504, str(exc),
                classification=classification, error_type="upstream",
            )
            self._apply_lock_only(
                provider, model, key, 30_000, "upstream unreachable",
                backoff_level=None,
            )
            return _AttemptOutcome(
                kind="fallback",
                error_text=f"upstream unreachable: {exc}",
                status=504,
                classification=classification,
            )

        if not seen_content:
            # Empty 200 on a stream: fall back; the client never saw it.
            self._record_failure(
                provider, model, key, body, 200,
                "empty 200 stream (no content within 45 s)", classification=None,
                error_type="upstream",
            )
            self._apply_lock_only(
                provider, model, key, 30_000, "empty 200 stream", backoff_level=None
            )
            return _AttemptOutcome(
                kind="fallback",
                error_text="upstream returned an empty 200 stream",
                status=200,
                classification=Classification(
                    action="transient", cooldown_ms=30_000, reason="empty 200 stream"
                ),
            )

        # Content seen: relay the buffered chunks, then the rest.
        # Usage arrives in the final chunk (include_usage); collect
        # it as the relay runs and record the request when done.
        def relay():
            nonlocal usage
            try:
                for chunk in buffered:
                    yield chunk
                for chunk in chunks:
                    _content, chunk_usage = _scan_sse_chunk(chunk)
                    if chunk_usage:
                        usage = chunk_usage
                    yield chunk
            finally:
                self._record_stream_success(provider, model, key, body, usage)

        return _AttemptOutcome(
            kind="success",
            status=200,
            response=_StreamResponse(relay()),
        )

    # -- success / failure bookkeeping --------------------------------------
    @staticmethod
    def _attempt_duration_ms() -> int | None:
        started = request_context.attempt_started.get()
        return max(0, round((time.monotonic() - started) * 1000)) if started is not None else None

    def _best_effort(self, label: str, fn) -> None:
        """Run one bookkeeping store call. Usage rows, lock rows and
        key patches are observability — a Supabase blip while
        writing one must never fail the client request (the row is
        lost, the answer is not). Observed live 2026-11-28: a
        dropped PostgREST connection inside record_usage turned an
        already-successful upstream answer into a dropped client
        connection. Routing READS (combo, keys, locks, quota) are
        NOT best-effort: without them there is nothing to route to,
        so those still raise and the request answers 500."""
        try:
            fn()
        except StoreError as exc:
            log.warning("bookkeeping %s failed, continuing: %s", label, exc)

    def _record_success(
        self, provider: str, model: str, key: dict, body: dict, response: ChatResponse
    ) -> None:
        usage = _canonical_usage(response.json().get("usage"))
        if usage is None:
            usage, estimated = _estimate_usage(body, response.body.decode("utf-8", "replace")), True
        else:
            estimated = False
        self._write_success(provider, model, key, body, usage, estimated, response.status)

    def _record_stream_success(
        self, provider: str, model: str, key: dict, body: dict, usage: dict | None
    ) -> None:
        if usage is not None:
            canonical = _canonical_usage(usage)
            estimated = False
        else:
            canonical, estimated = _estimate_usage(body, ""), True
        self._write_success(provider, model, key, body, canonical, estimated, 200)

    def _write_success(
        self, provider: str, model: str, key: dict, body: dict,
        usage: dict, estimated: bool, status: int,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        self._best_effort(
            "record_usage",
            lambda: self.store.record_usage(
                {
                    "created_at": now,
                    "provider": provider,
                    "model": model,
                    "provider_key_id": key.get("id"),
                    "endpoint": "/v1/chat/completions",
                    "prompt_tokens": usage.get("prompt_tokens"),
                    "completion_tokens": usage.get("completion_tokens"),
                    "cached_tokens": usage.get("cached_tokens"),
                    "cost_usd": 0,
                    "status_code": status,
                    "error_type": None,
                    "estimated": estimated,
                    "request_id": request_context.request_id.get(),
                    "duration_ms": self._attempt_duration_ms(),
                }
            ),
        )
        # Success clears this model's lock and resets backoff.
        self._best_effort(
            "delete_lock",
            lambda: self.store.delete_lock(provider, model, str(key.get("id"))),
        )
        self._best_effort(
            "update_key",
            lambda: self.store.update_key(
                str(key["id"]),
                {
                    "backoff_level": 0,
                    "last_used_at": now,
                    "consecutive_use_count": (key.get("consecutive_use_count") or 0) + 1,
                    "test_status": "active",
                    "last_error": None,
                    "error_code": None,
                    "status": "active",
                },
            ),
        )

    def _record_failure(
        self, provider: str, model: str, key: dict, body: dict, status: int,
        error_text: str, *, classification: Classification | None, error_type: str | None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        self._best_effort(
            "record_usage",
            lambda: self.store.record_usage(
                {
                    "created_at": now,
                    "provider": provider,
                    "model": model,
                    "provider_key_id": key.get("id"),
                    "endpoint": "/v1/chat/completions",
                    "prompt_tokens": None,
                    "completion_tokens": None,
                    "cached_tokens": None,
                    "cost_usd": 0,
                    "status_code": status,
                    "error_type": error_type,
                    "estimated": False,
                    "request_id": request_context.request_id.get(),
                    "duration_ms": self._attempt_duration_ms(),
                }
            ),
        )
        patch: dict = {
            "last_error": (error_text or "")[:200],
            "error_code": status,
            "last_error_at": now,
        }
        if classification is not None and classification.action == "backoff":
            patch["backoff_level"] = min((key.get("backoff_level") or 0) + 1, 15)
        if is_daily_cap_error(error_text):
            patch["status"] = "cooldown"
        self._best_effort(
            "update_key", lambda: self.store.update_key(str(key["id"]), patch)
        )

    def _apply_failure(
        self, provider: str, model: str, key: dict, body: dict,
        response: ChatResponse, classification: Classification, error_text: str,
    ) -> None:
        error_type = _error_type_for(classification, error_text)
        self._record_failure(
            provider, model, key, body, response.status, error_text,
            classification=classification, error_type=error_type,
        )
        duration = lock_duration_ms(classification, (key.get("backoff_level") or 0) + 1)
        if duration > 0:
            self._apply_lock_only(
                provider, model, key, duration,
                classification.reason or error_text[:100],
                backoff_level=(key.get("backoff_level") or 0) + 1,
            )

    def _apply_lock_only(
        self, provider: str, model: str, key: dict, duration_ms: int,
        reason: str, *, backoff_level: int | None,
    ) -> None:
        until = lock_until(duration_ms)
        level = backoff_level if backoff_level is not None else (key.get("backoff_level") or 0)
        self._best_effort(
            "upsert_lock",
            lambda: self.store.upsert_lock(
                {
                    "provider": provider,
                    "model": model,
                    "provider_key_id": key.get("id"),
                    "locked_until": until.isoformat(),
                    "backoff_level": level,
                    "reason": reason[:200],
                }
            ),
        )

    # -- result helpers -------------------------------------------------------
    def _success_result(self, outcome: _AttemptOutcome) -> ChatResult:
        if isinstance(outcome.response, _StreamResponse):
            return ChatResult(
                status=200,
                headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"},
                stream=outcome.response.chunks,
            )
        response = outcome.response
        assert response is not None
        return ChatResult(
            status=response.status,
            headers={"Content-Type": "application/json"},
            body=response.body,
        )

    @staticmethod
    def _error(status: int, message: str, headers: dict | None = None) -> ChatResult:
        body = json.dumps(
            {"error": {"message": message, "type": "gateway_error", "code": status}}
        ).encode("utf-8")
        merged = {"Content-Type": "application/json"}
        if headers:
            merged.update(headers)
        return ChatResult(status=status, headers=merged, body=body)


class _StreamResponse:
    """Wrapper so the router can return a streaming success."""

    def __init__(self, chunks) -> None:
        self.chunks = chunks


# -- helpers ------------------------------------------------------------------
def _has_usable_content(data: dict) -> bool:
    """A non-streaming response is usable when any choice carries
    message content or tool calls. An empty string with no tool
    calls is an empty 200."""
    choices = data.get("choices") or []
    for choice in choices:
        message = choice.get("message") or {}
        if (message.get("content") or "").strip():
            return True
        if message.get("tool_calls"):
            return True
    return False


def _scan_sse_chunk(chunk: bytes) -> tuple[bool, dict | None]:
    """Inspect one SSE chunk: does it carry content, and does it
    carry a final usage object? Returns (has_content, usage|None)."""
    has_content = False
    usage = None
    try:
        text = chunk.decode("utf-8", "replace")
    except Exception:
        return False, None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload in ("", "[DONE]"):
            continue
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(data.get("usage"), dict):
            usage = data["usage"]
        for choice in data.get("choices") or []:
            delta = choice.get("delta") or choice.get("message") or {}
            if (delta.get("content") or "").strip():
                has_content = True
            if delta.get("tool_calls"):
                has_content = True
    return has_content, usage


def _canonical_usage(usage: object) -> dict | None:
    """Canonicalise a provider usage object (9Router §3.5):
    prompt_tokens INCLUDES cache-read + cache-creation;
    cached_tokens is the cache-read subset."""
    if not isinstance(usage, dict):
        return None
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    if prompt is None and completion is None:
        return None
    details = usage.get("prompt_tokens_details") or {}
    cached = (
        details.get("cached_tokens")
        or usage.get("prompt_cache_hit_tokens")
        or 0
    )
    return {
        "prompt_tokens": int(prompt or 0),
        "completion_tokens": int(completion or 0),
        "cached_tokens": int(cached or 0),
    }


def _estimate_usage(request_body: dict, response_text: str) -> dict:
    """Chars/4 estimation when the provider omits usage
    (flagged estimated=true, +2000-token prompt buffer)."""
    prompt = len(json.dumps(request_body, default=str)) // 4 + ESTIMATE_BUFFER_TOKENS
    completion = len(response_text or "") // 4
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "cached_tokens": 0,
    }


def _error_type_for(classification: Classification, error_text: str) -> str:
    if is_daily_cap_error(error_text):
        return "daily_cap"
    if classification.action == "backoff":
        text = (error_text or "").lower()
        if "per minute" in text or "per-minute" in text or "rpm" in text:
            return "per_minute"
        return "upstream"
    if classification.action == "fixed":
        return "billing" if "402" in (error_text or "") else "auth"
    return "upstream"
