"""Test fakes: a scripted upstream client and a stub Supabase Auth.

These implement the same interfaces as the production clients so
the router and admin API can be exercised with no network and no
live services. Nothing here is used in production.
"""
from __future__ import annotations

import json

from .. import crypto
from ..store import MemoryStore
from ..upstream import ChatResponse, UpstreamError

# The encryption key every test fake uses. The router is built
# with this same key, so add_key_row() ciphertext decrypts.
TEST_ENCRYPTION_KEY = bytes.fromhex("11" * 32)


class FakeUpstream:
    """Scripted upstream client (stands in for server/upstream.py).

    Register responses per deployment:
      fake.set_json("or-1", 200, {"choices": [...], "usage": {...}})
      fake.set_stream("or-1", 200, [b"data: {...}\n\n", ...])
      fake.set_error("or-1", 429, {"error": {"message": "rate limit"}})
      fake.set_unreachable("or-1")  # connect error / timeout
    Every call is recorded in fake.calls as (deployment, payload).
    """

    def __init__(self) -> None:
        self.scripts: dict[str, tuple] = {}
        self.calls: list[tuple[str, dict]] = []

    def set_json(self, deployment: str, status: int, body: dict) -> None:
        self.scripts[deployment] = ("json", status, body)

    def set_stream(self, deployment: str, status: int, chunks: list[bytes]) -> None:
        self.scripts[deployment] = ("stream", status, chunks)

    def set_error(self, deployment: str, status: int, message: str) -> None:
        self.scripts[deployment] = (
            "json",
            status,
            {"error": {"message": message, "type": "upstream_error", "code": status}},
        )

    def set_unreachable(self, deployment: str) -> None:
        """This deployment raises UpstreamError (timeout / no response)."""
        self.scripts[deployment] = ("unreachable", 0, None)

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
    ):
        self.calls.append((deployment, dict(payload)))
        kind, status, data = self.scripts.get(
            deployment, ("json", 404, {"error": {"message": "deployment not found"}})
        )
        if kind == "unreachable":
            raise UpstreamError(f"{provider}/{deployment}: simulated timeout")
        if stream:
            if kind == "stream":
                return status, {"Content-Type": "text/event-stream"}, iter(list(data))
            # A JSON script on a streaming call: emit it as one chunk.
            body = json.dumps(data).encode("utf-8")
            return status, {}, iter([body])
        if kind == "stream":
            body = b"".join(data)
            return ChatResponse(status, {}, body)
        return ChatResponse(status, {}, json.dumps(data).encode("utf-8"))


class FakeSupabase:
    """Stub GoTrue verification: only 'admin-jwt' is the admin."""

    ADMIN_USER = {"id": "admin-user-id", "email": "admin@example.com"}

    def __init__(self, admin_ids: set[str] | None = None) -> None:
        self.admin_ids = admin_ids if admin_ids is not None else {"admin-user-id"}

    def verify_user(self, access_token: str) -> dict | None:
        if access_token == "admin-jwt":
            return dict(self.ADMIN_USER)
        if access_token == "user-jwt":
            return {"id": "other-user-id", "email": "someone@example.com"}
        return None

    def ping(self) -> bool:
        return True

    def create_user(self, email: str, password: str) -> dict:
        return {"id": "guest-created-id", "email": email}

    def delete_user(self, user_id: str) -> None:
        return None


def seeded_store(store: MemoryStore | None = None) -> MemoryStore:
    """A MemoryStore with the default 'chat' combo and one admin.
    Pass a store (e.g. a failing-bookkeeping subclass) to seed it
    instead of a fresh MemoryStore."""
    store = store if store is not None else MemoryStore()
    store.upsert_combo(
        {
            "name": "chat",
            "steps": [
                "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                "nvidia_nim/meta/llama-3.2-90b-vision-instruct",
                "gemini/gemini-2.5-flash",
            ],
            "strategy": "fallback",
        }
    )
    store.set_setting("paid_fallback_enabled", {"grok": False})
    store.set_setting("fallback_strategy", {"default": "fill-first", "sticky_round_robin_limit": 3})
    store.admins["admin-user-id"] = {
        "user_id": "admin-user-id",
        "email": "admin@example.com",
    }
    return store


def add_key_row(
    store: MemoryStore,
    *,
    provider: str,
    deployment: str,
    model: str,
    priority: int = 1,
    daily_limit: int | None = 50,
    label: str = "test",
    plaintext: str | None = None,
) -> dict:
    """Insert a provider_keys row with a REAL ciphertext.

    The router decrypts every key before calling the upstream
    (LiteLLM used to hold the keys), so the dummy ``b"\\x00" * 40``
    from the LiteLLM era would fail decryption here. The plaintext
    is encrypted with TEST_ENCRYPTION_KEY — the same key the
    router tests build their Router with.
    """
    return store.insert_key(
        {
            "provider": provider,
            "label": label,
            "encrypted_key": crypto.encrypt_key(
                plaintext or f"sk-test-{deployment}", TEST_ENCRYPTION_KEY
            ),
            "key_last4": "test",
            "priority": priority,
            "is_active": True,
            "status": "active",
            "daily_limit": daily_limit,
            "daily_used": 0,
            "backoff_level": 0,
            "consecutive_use_count": 0,
            "model": model,
            "litellm_deployment": deployment,
            "models_status": "verified" if provider in ("gemini", "openrouter") else "unverified",
            "discovered_models": [model] if provider in ("gemini", "openrouter") else [],
            "meta": ({"model_probes": {model: {"status": "working"}}}
                     if provider in ("gemini", "openrouter") else {}),
        }
    )


def ok_completion(content: str = "hello", usage: dict | None = None) -> dict:
    body = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
    }
    if usage is not None:
        body["usage"] = usage
    return body


def sse_chunk(content: str) -> bytes:
    return (
        b'data: {"choices": [{"delta": {"content": "'
        + content.encode("utf-8")
        + b'"}}]}\n\n'
    )


def sse_usage_chunk(prompt: int, completion: int) -> bytes:
    return (
        b'data: {"choices": [], "usage": {"prompt_tokens": '
        + str(prompt).encode("ascii")
        + b', "completion_tokens": '
        + str(completion).encode("ascii")
        + b'}}\n\n'
    )
