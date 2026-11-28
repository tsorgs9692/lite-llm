"""Request hooks — the extension point for phase-2 features.

The router calls each registered hook on the final request body
just before dispatch, in registration order. A hook receives the
body dict and returns a (possibly modified) body dict, or the
original body unchanged. Hooks are FAIL-OPEN: any exception is
caught, logged, and the original body is dispatched untouched —
a token-saver bug must never fail a chat request.

Phase 2 plugs in here without touching the router:
  * RTK token compression — a hook that rewrites ``tool_result``
    content in place (per-tool filters, >=500 B and <=10 MiB gates,
    fail-open). See docs/fallback-design.md §8.
  * Caveman/Ponytail — hooks that append a terse system prompt.
    Style-changing, so default off and opt-in per admin setting.
  * Custom system-prompt injection — same hook shape.

Nothing is registered by default: the list starts empty and the
router behaves identically with or without hooks.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

log = logging.getLogger("lite-llm.hooks")

Hook = Callable[[dict], dict]

_HOOKS: list[tuple[str, Hook]] = []


def register_hook(name: str, hook: Hook) -> None:
    """Register a before-dispatch hook. Later hooks run after earlier ones."""
    _HOOKS.append((name, hook))


def list_hooks() -> list[str]:
    return [name for name, _ in _HOOKS]


def apply_hooks(body: dict) -> dict:
    """Run all registered hooks over a copy of the body, fail-open."""
    current = dict(body)
    for name, hook in _HOOKS:
        try:
            result = hook(current)
            if isinstance(result, dict):
                current = result
        except Exception:  # noqa: BLE001 — hooks must never fail a request
            log.exception("request hook %r failed; continuing with unmodified body", name)
    return current
