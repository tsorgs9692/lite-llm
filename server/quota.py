"""Quota — our OWN per-key daily counters.

No upstream exposes a quota/reset API (9Router learns quota only
from 429s), so the panel shows counters we compute ourselves from
usage_history (one row per request). Never sum keys into one pool: each
account's limit is its own (OpenRouter: 50/day per account).

Reset clocks (display only — the counters are keyed by UTC date,
so there is no midnight reset job that can fail):
  * OpenRouter: 00:00 UTC = 05:30 IST.
  * Gemini: midnight Pacific.
  * NVIDIA: no daily cap (per-minute only).
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))
PACIFIC = timezone(timedelta(hours=-8))  # PST; PDT is -7 — display only


def utc_today() -> date:
    return datetime.now(UTC).date()


def next_reset(provider: str, now: datetime | None = None) -> datetime | None:
    """Next quota reset as a datetime, for the panel countdown.

    Returns None when the provider has no daily reset.
    """
    from .providers import PROVIDERS

    entry = PROVIDERS.get(provider) or {}
    clock = entry.get("reset_clock")
    now = now or datetime.now(UTC)
    if clock == "utc-midnight":
        nxt = datetime.combine(now.date() + timedelta(days=1), time(0, 0), tzinfo=UTC)
        return nxt
    if clock == "pacific-midnight":
        pacific_now = now.astimezone(PACIFIC)
        nxt_date = pacific_now.date() + timedelta(days=1)
        nxt = datetime.combine(nxt_date, time(0, 0), tzinfo=PACIFIC)
        return nxt.astimezone(UTC)
    return None


def reset_label(provider: str) -> str:
    """Human-readable reset description for the panel."""
    from .providers import PROVIDERS

    clock = (PROVIDERS.get(provider) or {}).get("reset_clock")
    if clock == "utc-midnight":
        return "resets 00:00 UTC (05:30 IST)"
    if clock == "pacific-midnight":
        return "resets midnight Pacific"
    return "no daily cap"


def is_exhausted(daily_used: int | None, daily_limit: int | None) -> bool:
    """True when a key has used up its daily allowance."""
    if daily_limit is None:
        return False
    return (daily_used or 0) >= daily_limit
