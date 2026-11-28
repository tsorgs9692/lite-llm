# lite-llm — architecture

A private, free, self-hosted API gateway: one central key in front
of many upstream providers, with automatic fallback when a key hits
its limit. This document is the map of the code in `server/` — the
layers, the request data-flow, where each 9Router rule lives, and
how to extend it without rewriting the core.

Design bar (set by the owner): **advanced-level, future-proof,
modular first.** A new provider, a new model, a new fallback rule
or a new admin feature must slot in without touching the engine.

## 0. The one-sentence version

```
client --(central key)--> gateway ($PORT) --> router (fallback engine)
                                            --> LiteLLM (127.0.0.1:4000)
                                            --> upstream provider
```

The gateway is the front door and owns **auth, routing, quota and
locks**. LiteLLM owns **execution and translation** (one upstream
API shape → one OpenAI-shaped response). Supabase owns **all state**:
keys, locks, counters, combos, settings. Nothing about rotation,
quota or locks lives in process memory — Render free sleeps and
restarts, and memory does not survive either.

## 1. Layers

```
┌─────────────────────────────────────────────────────────────────┐
│  gateway.py  — front door (ThreadingHTTPServer on $PORT)        │
│    /health · /api/admin/* · POST /v1/chat/completions           │
│    GET /v1/models · reverse-proxy to LiteLLM (everything else)  │
├─────────────────────────────────────────────────────────────────┤
│  admin_api.py — thin admin backend (/api/admin/*)               │
│    Auth: GoTrue JWT verify + admins table. Plaintext keys are   │
│    never returned (key_last4 only).                             │
├───────────────────────────┬─────────────────────────────────────┤
│  router.py — fallback     │  providers.py — provider registry │
│  engine (two nested loops)│  (data, not branches): base_url,  │
│  + hooks.py (phase-2      │  auth header, validate URL,       │
│  request hooks)           │  default model, daily limit,      │
│                           │  reset clock, litellm prefix      │
├───────────┬───────────────┼─────────────────────────────────────┤
│ error_    │ quota.py      │ locks.py — backoff ladder,        │
│ rules.py  │ (per-key      │ is_locked, Retry-After format     │
│ (classifi-│ daily counters│                                     │
│ cation    │ + reset       │ crypto.py — AES-256-GCM           │
│ table as  │ clocks)       │ encrypt/decrypt, key_last4        │
│ data)     │               │                                     │
├───────────┴───────────────┴─────────────────────────────────────┤
│  store.py — Store interface: SupabaseStore (prod) /            │
│  MemoryStore (dev + tests). bytea as \x... hex at the boundary. │
│  supabase_client.py — stdlib-urllib PostgREST + GoTrue client.  │
│  litellm_client.py — LiteLLM boundary: chat, probe, models,     │
│  create/delete deployment, health.                              │
├─────────────────────────────────────────────────────────────────┤
│  supervisor.py — production entrypoint: starts LiteLLM on       │
│  127.0.0.1:4000, waits for /health, seeds env keys, syncs       │
│  deployments, serves the gateway, kills LiteLLM on exit.       │
│  gateway_dev.py — dev entrypoint (gateway only, MemoryStore).   │
│  seed.py — env-key seeding + deployment sync (idempotent).      │
│  config.py — env config, fail-fast validation.                  │
└─────────────────────────────────────────────────────────────────┘
         Supabase (Postgres + Auth) — the only state store
         provider_keys · model_locks · usage_history ·
         usage_ledger · combos · admin_settings · providers · admins
```

### Why these boundaries exist

| Layer | Knows about | Never knows about |
|---|---|---|
| `gateway.py` | HTTP, central-key probe, routing dispatch | providers, error tables |
| `router.py` | combos, key ordering, attempt loop, usage | HTTP, Supabase SQL, LiteLLM internals |
| `error_rules.py` | status + text → action + cooldown | providers, keys, storage |
| `providers.py` | one provider's shape + limits | routing, storage |
| `store.py` | tables, in the shape the layers above need | HTTP, providers |
| `litellm_client.py` | LiteLLM's HTTP API | providers, routing |

A layer is replaced by changing its module, not the callers. The
router calls `store` and `litellm` through narrow interfaces; tests
substitute fakes for both (`server/tests/fakes.py`).

## 2. Request data-flow

### Chat completion (the hot path)

```
1. POST /v1/chat/completions, Authorization: Bearer <central-key>
2. gateway.py probes the key: LiteLLM GET /v1/models with that token.
   200 → valid (cached 60 s, in-memory — a probe cache, NOT routing
   state; losing it only costs one extra probe). 401 → 401, stop.
   The router is only ever called with a VALID client key, so a 401
   during execution can never be confused with a bad central key.
3. router.handle_chat(payload):
   a. Resolve the model: "chat" (or any combo name) → combo rows from
      Supabase (`combos` table); "provider/model" → a one-step combo.
      Unknown name → 404. Strategy smart/fusion → 501 (phase 2).
   b. OUTER LOOP — combo steps, in order (chat = OpenRouter →
      NVIDIA → Gemini → custom → Grok). A step is skipped, never
      attempted, when its provider is disabled by settings
      (Grok: paid_fallback_enabled) or has no keys.
   c. INNER LOOP — keys for that provider, ordered by the provider's
      key strategy: fill-first (lowest priority first, default) or
      sticky round-robin (limit 3). A key is skipped, never attempted,
      when it is locked (model_locks) or its daily quota is exhausted
      (usage_ledger, counted by us — providers expose no countdown).
   d. Per attempt: request hooks run first (phase-2 extension point;
      empty by default, fail-open), then LiteLLM is called with the
      MASTER key and the deployment name.
      - JSON response: if the content is empty → empty-200 failover
        (30 s transient lock, move on). Else record usage and return.
      - Streaming response: peek up to 45 s for the first real content
        chunk; NOTHING is relayed to the client until content is seen.
        Empty stream → empty-200 failover. Real content → relay the
        buffered chunks + the rest, then record usage (usage chunk
        if the provider sent one, else chars/4 estimate + 2000 buffer,
        flagged `estimated: true`).
      - Failure: classify (error_rules) → lock the (provider, model,
        key) for the rule's cooldown, record the failure, move on.
        Request-scoped 4xx (400, context overflow) advances the chain
        WITHOUT locking the key. A 401 during execution is the
        provider rejecting ITS key — it locks that key, never the
        central one.
   e. Success clears that key's lock and resets its backoff level.
   f. All steps exhausted: if every failure was request-scoped, the
      FIRST failure is returned verbatim (it is the client's fault);
      otherwise 503 with `Retry-After` = earliest lock expiry, and a
      human-readable "reset after …" message.
4. Every attempt — success or failure — writes the usage ledger:
   one transaction, three writes (per-request row in usage_history,
   daily aggregate upsert in usage_ledger, lifetime counter in
   admin_settings), exactly like 9Router's bookkeeping.
```

### Admin call

```
1. POST /api/admin/*, Authorization: Bearer <Supabase JWT>
2. admin_api._require_admin: GoTrue GET /auth/v1/user (GoTrue owns
   signature verification — the gateway never handles the JWT secret),
   then the user id must be in the `admins` table. 401 / 403 otherwise.
   Empty admins table → 403 with a setup hint (register the admin
   user in SQL — see README §1).
3. The handler runs against the store; plaintext keys are encrypted
   (AES-256-GCM, ENCRYPTION_KEY from env) before insert, and a
   LiteLLM deployment is registered with the plaintext key over
   localhost only. Responses carry key_last4, never the key.
```

### Everything else

Any path that is not `/health`, `/api/admin/*`, `/v1/chat/completions`
or `/v1/models` is reverse-proxied to LiteLLM with the client's auth
(token replaced by the master key). This is how LiteLLM's `/ui` and
its management APIs stay reachable. **Caveat (documented, deliberate):**
proxy traffic bypasses the router's rules — it is a management path,
not a client path. Clients must use `/v1/chat/completions`.

## 3. Where each 9Router rule lives

(9Router learnings: `research_notes/.../9router-learnings.md`.)

| 9Router rule | Lives in | Notes |
|---|---|---|
| Two nested loops (per-provider key loop inside cross-provider combo loop) | `router.py` `_run_combo` (outer) + `_run_provider` (inner) | Combos are rows in `combos`; a `provider/model` string is a one-step combo. |
| Error-classification table (text rules first, then status) | `error_rules.py` — `TEXT_RULES`, `STATUS_RULES` (data, not branches) | 429 → exponential backoff (2 s base, 5 min cap, 15 levels); 401/402/403/404 → fixed 2 min; unmatched 5xx/timeout → 30 s transient; request-scoped 4xx (400, context overflow) → never cools. |
| HTTP 200 with empty content triggers fallback | `router.py` `_handle_json_attempt` + `_handle_stream_attempt` (45 s peek, nothing relayed until real content) | 30 s transient lock. LiteLLM cannot express this — the wrapper does. |
| Cooldowns are per-model locks | `model_locks` table via `store.py`; `locks.py` ladder | Lock key = (provider, model, provider_key_id). One bad model never blocks the whole key. |
| No generic quota/reset countdown exists | `quota.py` + `usage_ledger` | We count usage ourselves. OpenRouter reset 00:00 UTC = 05:30 IST (computed, not polled); Gemini midnight Pacific; NVIDIA has no daily cap. |
| Fill-first sequential drain (default), sticky round-robin opt-in | `router.py` `_order_keys` + `consecutive_use_count` in `provider_keys` | Round-robin is per-provider (`provider_strategies` setting), sticky limit 3. |
| Usage bookkeeping: 1 txn, 3 writes + chars/4 estimate | `store.py` `record_usage` | Per-request row + daily aggregate upsert + lifetime counter; estimate flagged `estimated: true` with a +2000-token buffer. |
| Secrets stored UNENCRYPTED in 9Router — do NOT copy | `crypto.py` + `config.py` | AES-256-GCM, key from `ENCRYPTION_KEY` env only (64 hex chars, fail-fast). Supabase never sees plaintext. |
| Rotation state in memory is lost on restart | `store.py` `SupabaseStore` | ALL state in Supabase. The only in-memory state is the 60 s central-key probe cache and the in-flight relay buffer — both safe to lose. |
| Log truncation + key masking | `admin_api.py` `_key_view` (`key_last4` only); `gateway.py` logs statuses, never bodies | No prompt/response logging anywhere (`--detailed_debug` is never used). |

## 4. How to add things (extension guide)

### A new provider

1. Add one entry to `PROVIDERS` in `server/providers.py`: `base_url`,
   `auth_header`, `validate_url`, `default_model`, `litellm_prefix`,
   `daily_limit`, `reset_clock`. No other file changes.
2. If the provider needs a non-standard validate call, add a branch
   in `validate_key` (same file) — that is the only place provider
   HTTP shapes live.
3. Add the provider row to `supabase/migrations/002_gateway.sql`'s
   `providers` seed (or insert it from the admin panel), and a
   fallback step in the `chat` combo if it belongs in the chain.
4. If the provider's free tier has a daily cap, set `daily_limit`;
   if it has none, `None` (quota counting is skipped automatically).
5. Tests: `server/tests/fakes.py` already scripts any deployment
   name — add a router test with the new provider in the combo.

### A new model

- Add the model to the combo steps (admin panel or `combos` table),
  or to `litellm_config.yaml` if it should also be a direct LiteLLM
  model. No code change. A model inherits its provider's rules;
  locks are per-model, so a new model starts unlocked.

### A new fallback rule

1. Add a row to `TEXT_RULES` (regex + action) or `STATUS_RULES`
   (status + action) in `server/error_rules.py`. **Text rules are
   evaluated before status rules** — that order is load-bearing
   (a 400 whose body says "rate limit" is a backoff, not a
   request-scoped error).
2. Actions: `"backoff"` (exponential), `"fixed"` (fixed duration),
   `"transient"` (30 s), `"request_scoped"` (no lock, advance),
   `"nvidia_degraded"` (15 min, model-scoped). If a new action is
   needed, add it to `Classification.action` and to
   `lock_duration_ms` in the same file — nowhere else.
3. Add a case to `server/tests/test_error_rules.py` pinning the new
   rule. The classification table is data; the test is the contract.

### A new admin feature

1. Add a route in `AdminAPI._route` (`server/admin_api.py`) and a
   handler method. Auth is already handled — every route goes
   through `_require_admin`.
2. If it needs new state, add the column/table to a new migration
   (`supabase/migrations/00N_*.sql`) and a method on the `Store`
   interface in `server/store.py` (implement in both `SupabaseStore`
   and `MemoryStore` — the dev/test store must stay in sync).
3. Wire the panel in `admin/app.js` (it already calls the admin API
   with the in-memory Supabase token).

### A new request hook (phase 2)

See §5 — `server/hooks.py` is the registry; the router calls
`apply_hooks(body)` on the final request body just before dispatch
(one call site, in `router._attempt`). A hook receives the body dict
and returns a modified (or unchanged) body dict; any exception is
caught and the original body is dispatched untouched (fail-open).

## 5. Phase-2 extension points (stubs/hooks, not dead code)

| Future piece | Where it plugs in | What exists today |
|---|---|---|
| **RTK token compression** (compress `tool_result` content before the attempt) | `server/hooks.py` — register a hook via `hooks.register_hook(name, fn)`; the router runs `hooks.apply_hooks(body)` on the final request body before dispatch and sends the returned body. Gates (from 9Router): ≥500 B, ≤10 MiB, fixed filter order, fail-open on any error. | The registry + the one call site in `router._attempt` + a docstring spec. No compressor is registered — nothing runs. |
| **Caveman / Ponytail prompts** (terse system-prompt injection) | Same hook registry (`hooks.register_hook`); or a combo-level `system_prompt` field in `combos`. | Registry only. Note the 9Router cost: ~150–250 input tokens/request — measure before enabling. |
| **Smart / fusion combos** (choose the best provider per request; merge multiple responses) | `router.py` `_run_combo`: strategy `"smart"` / `"fusion"` currently returns **501**. Implement `server/strategies.py` and dispatch from `_run_combo`. | The 501 + the strategy field in `combos` + the admin panel already sends strategies. |
| **External headroom proxy** (9Router's optional token-saving proxy) | A provider entry in `providers.py` with `base_url` pointing at the proxy; no router change. | Nothing — it is a config-level addition when wanted. |
| **Per-model cost tracking** | `usage_history.cost_usd` already exists; fill it from the provider's pricing table in `providers.py` when a provider reports prices. | Column + aggregation in `admin_api.usage` already sum it (always 0 today, since free models cost 0). |

## 6. Free-tier limits the design respects

| Limit | Value | How the design respects it |
|---|---|---|
| Render free web service | 512 MB RAM, 750 instance-hours/month pooled, sleeps after 15 min idle | **One service only** — the gateway runs inside the LiteLLM container (supervisor), not as a second service. No worker, no cron job, no background thread except LiteLLM itself. The gateway is stdlib-only + `cryptography` (small RSS); LiteLLM is the memory-heavy part. |
| Render free static site | 100 GB bandwidth/month | Admin SPA is vanilla JS, no build, no framework — a few KB. |
| Supabase free | 500 MB DB, 50k Auth MAU, pauses after 1 week idle | Usage rows are small; the ledger aggregates daily so the hot read is one row per key. A daily health-check (the gateway's own `/health` hit by any uptime monitor) keeps the project awake. RLS on, **0 policies** on key tables — all key access is via the service-role key, server-side only. |
| OpenRouter free | 50 req/day + 20 req/min per account; resets 00:00 UTC | Fill-first drain + self-counted daily ledger; a locked key is never retried before its lock expires. The router never sends a request it knows will 429. |
| NVIDIA NIM free | 40 req/min, no daily cap | No daily counter for NVIDIA (`daily_limit: None`); per-minute 429s still back off exponentially. |
| Gemini free | ~20 req/day, ~5 req/min (verify live) | Daily limit 20 in the registry; reset midnight Pacific. |
| Grok | No free tier | `paid_fallback_enabled` defaults to off for every provider; the step is skipped entirely unless the admin enables it AND a funded key exists. |

## 7. What is deliberately NOT here

- **No second service, worker or cron job** — the free tier cannot
  afford one; see §6.
- **No RTK / smart / fusion** — phase 2, §5.
- **No in-process rotation/quota/lock state** — Supabase or nothing.
- **No prompt/response logging** — keys and prompts are the
  liability; the gateway logs statuses and counts only.
- **No LiteLLM Router callbacks** — the router is a wrapper in
  front of LiteLLM, not a patch inside it, so a LiteLLM upgrade
  cannot silently break routing (the boundary is HTTP + the
  `litellm_client` module).

## 8. Verification (how this was checked)

- `python3 -m unittest discover -s server/tests -t .` — 64 tests,
  fakes only (no network, no Supabase, no LiteLLM). They pin:
  fill-first drain, 429 → lock → fallback to key 2, empty-200
  (JSON + streaming) failover, request-scoped 400 with no lock,
  all-locked → 503 + Retry-After, daily-quota skip, usage
  recording + estimation, streaming relay + usage, auth guards,
  add-key validation/encryption/registration, combo validation,
  settings toggle, clear-locks, crypto round-trip + tamper,
  backoff ladder, reset clocks, seed idempotency.
- End-to-end HTTP smoke test (ephemeral, `/tmp/smoke_gateway.py`):
  real gateway server against a fake LiteLLM over HTTP — health,
  central-key probe valid/invalid, `/v1/models`, streamed chat
  relay (chunked, no Content-Length), JSON chat, usage recording.
- `python3 -m py_compile` on all `server/` files; `node --check`
  on `admin/app.js`; YAML parse of `litellm_config.yaml` and
  `render.yaml`; migrations 001 + 002 applied in order on local
  PostgreSQL 16; secret grep over the repo (placeholders only).
