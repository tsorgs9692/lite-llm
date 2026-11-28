# Fallback design — the router's rules (what the router must implement)
#
# Source: 9Router reverse-engineering report
# (`research_notes/openrouter-key-gateway-free-20261128-1033/9router-learnings.md`,
# §3 routing engine, §8 rebuild spec, §9 checklist). The router
# (`server/router.py`) owns auth-adjacent routing: combo expansion,
# key selection, error classification and the usage ledger, and calls
# each provider's own API directly (`server/upstream.py`).
#
# NOTE (2026-11-28): this doc was written when LiteLLM was the
# execution engine; LiteLLM has since been REMOVED (its proxy alone
# idled over the 512 MB Render free tier). Where the body below says
# "LiteLLM does X / cannot do Y", read it as the historical contrast
# the rules were designed against — the router now implements all of
# it directly. The RULES themselves are unchanged and still the spec
# of record.
#
# IMPLEMENTATION STATUS (2026-11-28): this spec is now BUILT in
# `server/` — see ARCHITECTURE.md for the map from each rule to its
# module. The router is `server/router.py` (with
# `server/error_rules.py` as the classification table, `server/quota.py`
# and `server/locks.py` for counters and locks), the admin backend is
# `server/admin_api.py`, and the whole thing is exercised by 66 unit
# tests in `server/tests/` (fakes only — no network, no Supabase, no
# live provider) plus a local end-to-end HTTP test (`/tmp/e2e_local.py`).
# The rules below are still the spec of record; if code and doc ever
# disagree, the tests decide and the doc must be fixed.

## 1. Two nested loops (not one)

- **Outer loop — combos:** an ordered list of `provider/model` strings
  (the `combos` table; `chat` = OpenRouter → NVIDIA → Gemini → custom → Grok).
  The combo advances when a member fails in a fallback-eligible way.
- **Inner loop — per-provider keys:** ALL keys for one provider are tried
  before the combo advances. OpenRouter key 1 → key 2 → key 3, then the
  combo moves to NVIDIA.
- LiteLLM's `router_settings.fallbacks` expresses the outer loop.
  The inner loop is fill-first key order inside one model group.

## 2. Key selection — fill-first by default

- Lowest `priority` healthy key absorbs every request until it locks,
  then the next. For our 3 OpenRouter keys: key 1 drains, then key 2.
  Present this as normal in the admin panel, not as an error.
- Round-robin is an admin toggle, sticky limit 3 consecutive uses
  (9Router default). LiteLLM has no built-in sticky round-robin —
  implement it in the router layer (`consecutive_use_count` in
  `provider_keys`), not in LiteLLM config.

## 3. Error classification table (verbatim from 9Router §3.3)

Evaluated top-to-bottom: **text rules first, then status rules.**

| Match | Action |
|---|---|
| Text (case-insensitive): `rate limit`, `too many requests`, `quota exceeded`, `insufficient credit`, `credit balance is too low`, `capacity`, `overloaded` | Fallback + exponential backoff (2 s base, 5 min cap, 15 levels) |
| Text: `no credentials` | Fallback + fixed 2 min lock |
| Text: `request not allowed` | Fallback + 5 s lock |
| Text: `improperly formed request` | Fallback + fixed 2 min lock |
| Text: NVIDIA `degraded` | Fallback + 15 min lock, **model-scoped only** — the key stays usable for other models |
| Status 401 / 402 / 403 / 404 | Fallback + fixed 2 min lock |
| Status 429 | Fallback + exponential backoff |
| Anything unmatched (500/502/503/504, timeouts, network errors) | Fallback + 30 s transient lock |
| **Request-scoped 4xx: any 400–499 except 401/402/403/429 that matched no text rule** | **Combo advances to the next MODEL, but the key is NEVER cooled** (`shouldFallback: false, cooldownMs: 0`). Cooling a healthy key on a bad request (context overflow, bad param) makes every later request fail with a copy of the same error. LiteLLM's default would mark the deployment unhealthy on 400s — exclude them. |

Per-provider notes:
- **OpenRouter 429s come in two kinds.** Account-cap 429 (`free-models-per-day` in the message) → that key is done until 00:00 UTC; upstream-provider 429 (`error.metadata.provider_code` set) → switching keys does NOT help; switch MODEL instead.
- **Gemini 429:** read `error.details[].quotaId` (`…PerMinute…` vs `…PerDay…`) and `RetryInfo.retryDelay`, not just the status. A 402 means an empty prepay balance (since Sep 2026).
- **401/403 on API-key providers:** there is no refresh token, so refresh-and-retry is a no-op — lock 2 min and fall back. (9Router's refresh path only helps OAuth providers.)
- **Provider-reported reset times** (if any) override the backoff, capped at 30 min.

## 4. Cooldowns — per-model locks, not per-account

- A failure writes a lock for ONE model on ONE key: `model_locks`
  table (`provider, model, provider_key_id, locked_until, backoff_level`).
  One bad model never blocks the whole key.
- `backoff_level` increments per consecutive failure and **resets to 0
  on any success**. Level n cooldown = min(2s × 2^(n-1), 5 min).
- If ALL keys for a provider are locked, the router returns HTTP 503
  with a `Retry-After` header (seconds) and a body like
  "… (reset after 2m 30s)".
- Clearing: on success, clear that model's lock plus any expired locks.
  Marking a key active manually wipes all its locks.
- LiteLLM's `cooldown_time: 60` in `litellm_config.yaml` is a coarse
  approximation only. The table above is the authority.

## 5. Empty-200 failover (LiteLLM does NOT do this)

- HTTP 200 with zero usable content is a fallback trigger:
  streaming responses are peeked for real content (45 s deadline);
  non-streaming JSON is checked for empty content.
- Implement in the router wrapper: peek the stream, and if nothing
  arrives, close it and advance the combo. Never return an empty
  200 to the client as a success.

## 6. Quota / usage — count it ourselves

- There is **no generic quota/reset countdown**: OpenRouter, NVIDIA
  and Gemini expose no reset API. 9Router learns quota only from 429s.
- Our panel shows OUR OWN daily counter per key (from `usage_history`),
  with OpenRouter reset computed as 00:00 UTC = **05:30 IST**.
- Usage bookkeeping is one transaction, three writes (9Router §3.5):
  (1) `usage_history` row per request, (2) `usage_ledger` upsert —
  a last-write snapshot, NOT an aggregate (PostgREST
  merge-duplicates overwrites `requests` to 1; counts read
  `usage_history` — 2026-11-28 audit), (3) lifetime counter. Canonical usage: `prompt_tokens` INCLUDES
  cache-read + cache-creation; `cached_tokens` is the cache-read subset.
  When the provider omits usage, estimate chars/4 and flag
  `estimated: true` (plus a +2000-token buffer on prompt/total).
- Counters stay PER-CONNECTION (`byAccount`). Never present summed keys
  as one pool — each account's 50/day is its own.
- Daily counters are best computed from `usage_history` for the current
  UTC day, so there is no midnight reset job that can fail.

## 7. What NOT to copy from 9Router

- Plaintext key storage; hard-coded default secrets (local API-key
  secret, `123456` dashboard password); JWT dashboard auth with a
  code default. Our keys are AES-256-GCM encrypted; the admin login
  is Supabase Auth with signups OFF and no code-default password.
- In-memory rotation/quota maps (lost on restart). Ours live in Supabase.
- OAuth subscription-tier machinery, reset-credit spend endpoints,
  live quota APIs — our upstreams are API-key only; Grok stays paid/OFF.
- Antigravity MITM proxy + local CA install; CLI settings writers.
- Fusion/smart combos (judge models cost extra requests) — ship
  fallback + round-robin first; smart/fusion are phase 2 if ever.
- Headroom external compression proxy — skip.
- Stale README pricing/limit numbers (OpenRouter "200/day") — always
  verify limits live. The verified numbers are in the research report.

## 8. Phase 2 (deferred — do not build now)

- RTK-style `tool_result` compression (fail-open, applied at the final
  body just before dispatch); Caveman/Ponytail terse-prompt toggles
  (default off); smart/fusion combo strategies; per-model capability
  auto-reorder (vision/pdf/audio). Only after the core gateway works.
