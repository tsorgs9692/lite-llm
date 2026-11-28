"""Test fakes: a scripted LiteLLM and a stub Supabase Auth.

These implement the same interfaces as the production clients so
the router and admin API can be exercised with no network and no
live services. Nothing here is used in production.
"""
from __future__ import annotations

import json

from ..litellm_client import ChatResponse
from ..store import MemoryStore


class FakeLiteLLM:
    """Scripted LiteLLM.

    Register responses per deployment:
      fake.set_json("or-1", 200, {"choices": [...], "usage": {...}})
      fake.set_stream("or-1", 200, [b"data: {...}\n\n", ...])
      fake.set_error("or-1", 429, {"error": {"message": "rate limit"}})
    Every call is recorded in fake.calls as (deployment, payload).
    """

    def __init__(self) -> None:
        self.scripts: dict[str, tuple] = {}
        self.calls: list[tuple[str, dict]] = []
        self.valid_tokens: set[str] = {"central-key"}
        self.deployments: set[str] = set()
        self.created_deployments: list[dict] = []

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

    def chat_completions(self, deployment: str, payload: dict, *, stream: bool):
        self.calls.append((deployment, dict(payload)))
        kind, status, data = self.scripts.get(
            deployment, ("json", 404, {"error": {"message": "deployment not found"}})
        )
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

    def probe_key(self, token: str) -> bool:
        return token in self.valid_tokens

    def list_models(self) -> list[dict]:
        return [{"id": d} for d in sorted(self.deployments)]

    def create_deployment(self, deployment, *, model, api_key, api_base=None) -> bool:
        self.deployments.add(deployment)
        self.created_deployments.append(
            {"deployment": deployment, "model": model, "api_base": api_base}
        )
        return True

    def delete_deployment(self, deployment: str) -> bool:
        self.deployments.discard(deployment)
        return True

    def health(self) -> bool:
        return True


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


def seeded_store() -> MemoryStore:
    """A MemoryStore with the default 'chat' combo and one admin."""
    store = MemoryStore()
    store.upsert_combo(
        {
            "name": "chat",
            "steps": [
                "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                "nvidia/meta/llama-3.2-90b-vision-instruct",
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
) -> dict:
    """Insert a provider_keys row with a dummy ciphertext."""
    return store.insert_key(
        {
            "provider": provider,
            "label": label,
            "encrypted_key": b"\x00" * 40,  # dummy — router never decrypts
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
            "meta": {},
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
