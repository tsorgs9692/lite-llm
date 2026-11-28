"""Per-model locks — cooldowns that never block a whole key.

A failure locks ONE (provider, model, key) triple until
``locked_until``. Other models on the same key stay usable, and
other keys are unaffected. Locks live in the Supabase
``model_locks`` table (never in process memory — Render free
restarts lose memory).

Backoff ladder (docs/fallback-design.md §4, from 9Router §3.4):
  level n cooldown = min(2 s x 2^(n-1), 5 min), max level 15.
  backoff_level increments per consecutive failure and resets to 0
  on any success.

Fixed locks: 401/402/403/404 = 2 min; transient = 30 s;
NVIDIA "degraded" = 15 min (model-scoped only).
Request-scoped 4xx (400, context overflow, bad param) writes NO
lock at all — see error_rules.classify().
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .error_rules import (
    BACKOFF_BASE_MS,
    BACKOFF_MAX_LEVEL,
    BACKOFF_MAX_MS,
    Classification,
)

UTC = timezone.utc


def backoff_ms(level: int) -> int:
    """Cooldown for a backoff level (1-based). Capped at 5 min."""
    level = max(1, min(int(level), BACKOFF_MAX_LEVEL))
    return min(BACKOFF_BASE_MS * (2 ** (level - 1)), BACKOFF_MAX_MS)


def lock_duration_ms(classification: Classification, backoff_level: int) -> int:
    """How long this failure should lock the triple, in milliseconds."""
    if classification.action == "backoff":
        return backoff_ms(backoff_level)
    if classification.action in ("fixed", "transient"):
        return classification.cooldown_ms
    return 0  # request_scoped: no lock


def lock_until(duration_ms: int, now: datetime | None = None) -> datetime:
    now = now or datetime.now(UTC)
    return now + timedelta(milliseconds=duration_ms)


def is_locked(locked_until: str | datetime | None, now: datetime | None = None) -> bool:
    """True when a stored locked_until is still in the future."""
    if not locked_until:
        return False
    if isinstance(locked_until, str):
        locked_until = datetime.fromisoformat(locked_until.replace("Z", "+00:00"))
    now = now or datetime.now(UTC)
    return locked_until > now


def format_retry_after(locked_until: str | datetime, now: datetime | None = None) -> str:
    """Human 'reset after 2m 30s' string (9Router formatRetryAfter)."""
    if isinstance(locked_until, str):
        locked_until = datetime.fromisoformat(locked_until.replace("Z", "+00:00"))
    now = now or datetime.now(UTC)
    seconds = max(0, int((locked_until - now).total_seconds()))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if hours:
        parts.append(f"{hours}h")
    if minutes or hours:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)
