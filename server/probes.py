"""Small real chat probes. Listing a model is not evidence it responds.

Only free-tier providers are eligible; paid/custom providers are never probed
automatically. A probe sends a short prompt, caps output at 128 tokens, and
stores status/latency only, never prompt or response content.
"""
from __future__ import annotations

import time

from .providers import resolve_chat_endpoint
from .upstream import UpstreamClient, UpstreamError

FREE_PROVIDERS = frozenset({"openrouter", "nvidia_nim", "gemini"})


def probe_model(provider: str, model: str, key: str, *, timeout: int = 12) -> dict:
    if provider not in FREE_PROVIDERS or (provider == "openrouter" and not model.endswith(":free")):
        return {"status": "skipped", "reason": "automatic probes are limited to free-tier models"}
    if provider == "nvidia_nim" and timeout == 12:
        # Hosted NVIDIA endpoints can cold-start; don't mark a good key
        # unhealthy just because its first model takes a few seconds longer.
        timeout = 30
    started = time.monotonic()
    try:
        base, bare, auth = resolve_chat_endpoint(provider, model, {})
        response = UpstreamClient(timeout=timeout).chat_completions(
            deployment="model-probe", provider=provider, model=bare,
            api_key=key, api_base=base, auth_header=auth,
            # Reasoning-capable NIM models may spend a tiny token budget on
            # hidden reasoning and return empty visible content. 128 is still
            # a small probe, but leaves enough room for a usable short reply.
            payload={"messages": [{"role": "user", "content": "Reply with OK."}], "max_tokens": 128},
        )
        data = response.json()
        choices = data.get("choices") or []
        message = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        # Some reasoning models return an empty content but non-empty reasoning.
        # They have not delivered usable chat text for this check.
        working = response.status == 200 and isinstance(content, str) and bool(content.strip())
        result = {
            "status": "working" if working else "failed",
            "http_status": response.status,
            "latency_ms": round((time.monotonic() - started) * 1000),
        }
        if not working and response.status == 200:
            result["reason"] = "empty chat response"
        return result
    except (UpstreamError, ValueError, OSError):
        return {"status": "failed", "reason": "provider could not complete the probe",
                "latency_ms": round((time.monotonic() - started) * 1000)}

