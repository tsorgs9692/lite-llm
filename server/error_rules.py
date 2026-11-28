"""Error classification — the 9Router error table, as DATA.

Source of truth: 9Router ``open-sse/config/errorConfig.js`` +
``open-sse/services/accountFallback.js:checkFallbackError()``
(reverse-engineered in research_notes/.../9router-learnings.md §3.3).

Evaluation order (verbatim from 9Router):
  1. Text rules first (case-insensitive substring match on the
     upstream error message), top to bottom.
  2. Then status rules.
  3. Anything unmatched falls through to the transient default.

A rule is a plain dict — adding a provider quirk or a new error
shape means appending a row here, never touching the classifier
or the router. ``cooldown_ms`` is the lock duration for the
(provider, model, key) triple; ``action`` tells the router what
to do with the key:

  * ``backoff``        — exponential backoff (2 s base, 5 min cap,
                         level increments per consecutive failure).
  * ``fixed``          — fixed lock, ``cooldown_ms``.
  * ``transient``      — short fixed lock, ``cooldown_ms``.
  * ``request_scoped`` — the request itself was bad (400, context
                         overflow, bad param). The combo advances to
                         the next MODEL, but the key is NEVER cooled:
                         cooling a healthy key on a bad request makes
                         every later request fail the same way.

The classifier returns a ``Classification``; the router (and the
lock helper) decide what to persist from it.
"""
from __future__ import annotations

from dataclasses import dataclass

# -- Durations (milliseconds) -------------------------------------------
BACKOFF_BASE_MS = 2_000      # level 1 = 2 s; see locks.backoff_ms for the ladder
BACKOFF_MAX_MS = 300_000     # 5 min cap
BACKOFF_MAX_LEVEL = 15
FIXED_AUTH_MS = 120_000      # 401/402/403/404 and "no credentials" etc.
TRANSIENT_MS = 30_000        # unmatched 5xx / timeouts / network errors
DEGRADED_MS = 900_000        # NVIDIA "degraded": 15 min, model-scoped only
REQUEST_NOT_ALLOWED_MS = 5_000
PROVIDER_RESET_CAP_MS = 1_800_000  # provider-reported reset, capped at 30 min


@dataclass(frozen=True)
class Classification:
    """What the router should do after a failed attempt."""

    action: str  # backoff | fixed | transient | request_scoped
    cooldown_ms: int
    should_fallback: bool = True
    model_scoped_only: bool = False
    reason: str = ""


# -- The table ------------------------------------------------------------
# Each rule: either {"text": "..."} (substring, case-insensitive) or
# {"status": [401, ...]}. Text rules are evaluated before status
# rules, in list order. The first match wins.
TEXT_RULES: list[dict] = [
    # Rate-limit / quota / capacity language — exponential backoff.
    {"text": "rate limit", "action": "backoff", "reason": "rate limit text"},
    {"text": "too many requests", "action": "backoff", "reason": "too many requests text"},
    {"text": "quota exceeded", "action": "backoff", "reason": "quota exceeded text"},
    {"text": "insufficient credit", "action": "backoff", "reason": "insufficient credit text"},
    {"text": "credit balance is too low", "action": "backoff", "reason": "credit balance too low text"},
    {"text": "capacity", "action": "backoff", "reason": "capacity text"},
    {"text": "overloaded", "action": "backoff", "reason": "overloaded text"},
    # Auth-shaped text errors — fixed 2 min lock.
    {"text": "no credentials", "action": "fixed", "cooldown_ms": FIXED_AUTH_MS,
     "reason": "no credentials text"},
    {"text": "improperly formed request", "action": "fixed", "cooldown_ms": FIXED_AUTH_MS,
     "reason": "improperly formed request text"},
    # Short lock.
    {"text": "request not allowed", "action": "fixed",
     "cooldown_ms": REQUEST_NOT_ALLOWED_MS, "reason": "request not allowed text"},
    # Provider-specific: NVIDIA "degraded" — 15 min, model-scoped only.
    # The key stays usable for other models.
    {"text": "degraded", "action": "fixed", "cooldown_ms": DEGRADED_MS,
     "model_scoped_only": True, "reason": "nvidia degraded"},
]

STATUS_RULES: list[dict] = [
    {"status": [401, 402, 403, 404], "action": "fixed",
     "cooldown_ms": FIXED_AUTH_MS, "reason": "auth/billing/not-found status"},
    {"status": [429], "action": "backoff", "reason": "429 status"},
]

# Request-scoped 4xx: any 400-499 except 401/402/403/429 that matched
# no text rule above. Handled in classify() — never cooled.
_REQUEST_SCOPED_STATUSES = frozenset(
    s for s in range(400, 500) if s not in (401, 402, 403, 429)
)


def classify(status: int | None, error_text: str | None) -> Classification:
    """Classify one failed upstream attempt.

    ``status`` is the HTTP status (None for network/timeout errors).
    ``error_text`` is the upstream error body/message (may be empty).
    """
    text = (error_text or "").lower()

    # 1. Text rules first, in order.
    for rule in TEXT_RULES:
        if rule["text"] in text:
            return Classification(
                action=rule["action"],
                cooldown_ms=rule.get("cooldown_ms", 0),
                model_scoped_only=rule.get("model_scoped_only", False),
                reason=rule["reason"],
            )

    # 2. Status rules.
    if status is not None:
        for rule in STATUS_RULES:
            if status in rule["status"]:
                return Classification(
                    action=rule["action"],
                    cooldown_ms=rule.get("cooldown_ms", 0),
                    reason=rule["reason"],
                )
        # 3a. Request-scoped 4xx: advance the combo, never cool the key.
        if status in _REQUEST_SCOPED_STATUSES:
            return Classification(
                action="request_scoped",
                cooldown_ms=0,
                reason=f"request-scoped {status} (bad request, key stays healthy)",
            )

    # 3b. Anything unmatched (5xx, timeouts, network errors): transient.
    return Classification(
        action="transient",
        cooldown_ms=TRANSIENT_MS,
        reason=f"unmatched status {status}" if status is not None else "network/timeout",
    )


def is_daily_cap_error(error_text: str | None) -> bool:
    """True when an OpenRouter 429 is the ACCOUNT daily cap, not
    upstream saturation. The key is then done until 00:00 UTC — a
    different fact from a backoff lock, and the panel shows it as
    'daily cap reached' rather than a transient error.

    Detection (research report §1.4): the message contains
    'free-models-per-day'. Upstream-provider 429s instead carry
    error.metadata.provider_code — switching keys does NOT help
    those; switch MODEL instead.
    """
    return "free-models-per-day" in (error_text or "").lower()


def is_upstream_provider_429(error_text: str | None) -> bool:
    """True when a 429 names an upstream provider code — the account
    is fine, the provider behind OpenRouter is saturated."""
    return "provider_code" in (error_text or "")
