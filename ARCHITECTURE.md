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
                                            --> upstream provider (direct)
```

The gateway is the front door and owns **auth, routing, quota and
locks**. The upstream client (`server/upstream.py`) owns **execution**:
one direct HTTPS call per attempt to the provider's own
OpenAI-compatible API. Supabase owns **all state**: keys, locks,
counters, combos, settings. Nothing about rotation, quota or locks
lives in process memory — Render free sleeps and restarts, and
memory does not survive either.

> LiteLLM was the original execution engine and was removed
> 2026-11-28: the LiteLLM proxy alone idles at ~533 MB with no DB
> and ~586 MB with Postgres — over the 512 MB Render free tier —
> so the deploy was OOM-killed before LiteLLM ever bound a port.
> The minimal proxy measures ~32 MB RSS. What was lost with it:
> LiteLLM's `/ui`, virtual keys/budgets/spend UI, 100+ provider
> normalisation, Prometheus/callbacks and the MCP gateway — none
> needed for a single private user. The central key is the
> `LITELLM_MASTER_KEY` env value (name kept so the Render env
> contract does not change), compared locally — plus dashboard-
> generated central keys from the `central_keys` table (migration
> 003, 2026-11-28; see docs/api-keys-design.md for the provider
> research behind the format and the SHA-256 storage decision).

## 1. Layers

```
┌─────────────────────────────────────────────────────────────────┐
│  gateway.py  — front door (ThreadingHTTPServer on $PORT)        │
│    /health · GET /api/admin/config (public, anon key only) ·     │
│    /api/admin/* · POST /v1/chat/completions                     │
│    GET /v1/models · 404 JSON (everything else)                  │
├─────────────────────────────────────────────────────────────────┤
│  admin_api.py — thin admin backend (/api/admin/*)               │
│    Auth: GoTrue JWT verify + admins table. Plaintext keys are   │
│    never returned (key_last4 only). New read-only routes:       │
│    GET /providers, /locks, /database (row counts + recent rows, │
│    encrypted_key stripped). Central keys: POST/GET              │
│    /central-keys, POST /central-keys/{id}/revoke — the full key │
│    is returned exactly once, at creation; only its SHA-256      │
│    hash + last4 are stored (migration 003).                     │
├───────────────────────────┬─────────────────────────────────────┤
│  router.py — fallback     │  providers.py — provider registry │
│  engine (two nested loops)│  (data, not branches): base_url,  │
│  + hooks.py (phase-2      │  auth header, validate URL,       │
│  request hooks)           │  default model, daily limit,      │
│                           │  reset clock                      │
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
│  upstream.py — direct provider calls: chat, stream, errors.    │
│  render_sync.py — dashboard -> Render env-var mirror (stdlib   │
│  urllib): slot allocation + GET-merge-full-PUT, best-effort.    │
│  discovery.py — per-key free-model discovery (stdlib urllib):   │
│  calls the provider's models endpoint WITH the key, filters to  │
│  the free models that key can use; never raises, never logs or  │
│  returns the key. models.py — the GET /v1/models list builder   │
│  (shared by the gateway and the panel's Central Key section).   │
├─────────────────────────────────────────────────────────────────┤
│  supervisor.py — production entrypoint: binds $PORT, seeds env │
│  keys, serves the gateway until SIGTERM/SIGINT.                 │
│  gateway_dev.py — dev entrypoint (gateway only, MemoryStore).   │
│  seed.py — env-key seeding (idempotent; up to 3 keys per        │
│  provider: OPENROUTER_API_KEY_1/2/3, NVIDIA_API_KEY[_2/_3],     │
│  GEMINI_API_KEY[_2/_3]). Skips an env key whose exact value     │
│  already has a dashboard row (mirror restart — see §2).         │
│  config.py — env config, fail-fast validation. RENDER_API_KEY   │
│  (optional) enables the Render mirror; RENDER_SERVICE_ID        │
│  defaults to the lite-llm-gateway service.                     │
└─────────────────────────────────────────────────────────────────┘
         Supabase (Postgres + Auth) — the only state store
         provider_keys · model_locks · usage_history ·
         usage_ledger · combos · admin_settings · providers · admins
```

### Why these boundaries exist

| Layer | Knows about | Never knows about |
|---|---|---|
| `gateway.py` | HTTP, central-key auth, routing dispatch | providers, error tables |
| `router.py` | combos, key ordering, attempt loop, usage | HTTP, Supabase SQL, upstream internals |
| `error_rules.py` | status + text → action + cooldown | providers, keys, storage |
| `providers.py` | one provider's shape + limits | routing, storage |
| `store.py` | tables, in the shape the layers above need | HTTP, providers |
| `upstream.py` | one provider's HTTP API | providers, routing |

A layer is replaced by changing its module, not the callers. The
router calls `store` and `upstream` through narrow interfaces;
tests substitute fakes for both (`server/tests/fakes.py`).

## 2. Request data-flow

### Chat completion (the hot path)

```
1. POST /v1/chat/completions, Authorization: Bearer <central-key>
2. gateway.py validates the key locally: constant-time compare
   against the `LITELLM_MASTER_KEY` env value (the central key),
   OR a SHA-256 hash lookup in `central_keys` (migration 003) for
   a dashboard-generated key — active and unexpired only, with a
   best-effort last_used_at/use_count touch that never fails the
   request. No probe, no cache — the comparison costs nothing and
   revocation takes effect on the next request. 401 → 401,
   stop. The router is only ever called with a VALID client key,
   so a 401 during execution can never be confused with a bad
   central key.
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
      (usage_history, counted by us — providers expose no countdown).
   d. Per attempt: request hooks run first (phase-2 extension point;
      empty by default, fail-open), then the router decrypts the
      key (AES-256-GCM) and calls the provider's own API directly
      (server/upstream.py) with that key and the bare model id.
      A transport failure (connect error, timeout, dropped stream)
      is a per-key transient failure: record it, lock the key
      30 s, move to the next key.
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
4. Every attempt — success or failure — writes usage bookkeeping:
   one transaction, three writes (per-request row in usage_history,
   daily upsert in usage_ledger, lifetime counter in
   admin_settings), exactly like 9Router's bookkeeping — with one
   correction (2026-11-28 audit): PostgREST merge-duplicates
   OVERWRITES the ledger row, so the ledger is a last-write
   snapshot, NOT an aggregate, and nothing counts from it.
   `daily_used()` and `usage_summary()` read usage_history (one row
   per request) instead.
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
   (AES-256-GCM, ENCRYPTION_KEY from env) before insert. No
   registration step exists: the router resolves store rows at
   request time, so the key joins the rotation immediately.
   Responses carry key_last4, never the key.
4. After a successful add/delete, the handler mirrors the change
   into Render env vars (server/render_sync.py — see "Dashboard →
   Render env-var mirror" below) and attaches a `render_sync`
   object to the response. The mirror is best-effort and never
   fails the request: the Supabase add/delete already succeeded.

### Dashboard → Render env-var mirror (2026-11-28)

The owner asked: keys added in the dashboard must ALSO be saved to
Render env vars automatically, so he never adds keys in Render
directly again. `server/render_sync.py` does it; Supabase stays
the source of truth.

* **Slots.** `OPENROUTER_API_KEY_1/2/3`, `NVIDIA_API_KEY[_2/_3]`,
  `GEMINI_API_KEY[_2/_3]`, `XAI_API_KEY` (single slot). The legacy
  unnumbered NVIDIA/Gemini vars are slot 1. Custom providers have
  no slot (seed.py never seeds them) — their sync reports
  "skipped" and they stay Supabase-only.
* **Allocation.** A slot already holding the SAME value is reused
  (never duplicated); otherwise the next free numbered slot; if
  all slots are full the sync reports `slots_full` and nothing is
  overwritten.
* **GET-merge-full-PUT.** Render's PUT replaces the WHOLE env list
  — a partial PUT once wiped LITELLM_MASTER_KEY. The module only
  ever PUTs a list built by GET-then-merge (read current list,
  change one entry, send the full list back). There is exactly one
  PUT call site (`put_env`); tests pin that it always receives
  the merged full list.
* **Best-effort.** If the Render API call fails (no token, network,
  API error), the dashboard add still succeeds — the key works
  immediately from Supabase — and the response carries
  `render_sync: {status: "failed", message: ...}` so the panel
  shows a clear warning. `GET /api/admin/health` and `/overview`
  also carry `render_sync: {enabled, service_id}`; the panel
  renders a persistent note in the Keys section, and the public
  `GET /api/admin/config` carries `render_sync_enabled` (boolean,
  no secret).
* **Delete mirrors in reverse.** The env var is removed ONLY when
  its value matches the deleted key exactly; a var whose value
  differs is never touched.
* **Token.** `RENDER_API_KEY` env var on lite-llm-gateway (the
  owner's existing Render API key, added once in the Render
  dashboard). Without it the mirror is disabled and the panel says
  so. The token value is never logged and never appears in any
  returned message — error messages carry only method, path and
  HTTP status.
* **Restart interplay.** Setting an env var triggers a Render
  redeploy, and the restart re-runs seed.py. To stop the seed from
  creating a SECOND row for the same key (dashboard row + env row
  = the same key rotated twice), seed.py skips an env key whose
  exact plaintext value already has a row (decrypt-compare, not
  last4). The env var then acts as that key's backup copy.
* **Redeploy cost.** Every mirrored add/delete restarts the
  gateway (~30–60 s cold start on the free tier). The panel says
  so in the sync note and in each sync message. This is a Render
  behaviour; no code can avoid it short of batching changes,
  which would break the "mirror immediately" requirement.
```

**Admin-panel latency (2026-11-28 fix).** Every admin endpoint
used to fan out over sequential Supabase round-trips (~50–150 ms
each): `/database` did 16 sequential calls (~2.2 s simulated),
`/overview` 12 (~1.4 s), and the panel's section loaders fetched
sequentially too — so every sidebar click waited seconds on a warm
gateway. Fixed on both sides:

- Server: `admin_api._run_parallel` (ThreadPoolExecutor) — the
  per-table work in `/database` and the per-key `daily_used` calls
  plus the day-stats in `/overview`/`/keys` run in one wave;
  `_require_admin` now costs one store call in the common path
  (was two). Measured with a 120 ms simulated round-trip:
  `/database` 2.16 s → 0.36 s, `/overview` 1.44 s → 0.36 s,
  `/keys` 0.96 s → 0.37 s, everything else ≤ 0.24 s.
- Panel: stale-while-revalidate — each section renders its cached
  data instantly on click and refreshes in the background
  ("refreshing…" in the topbar); section endpoints fetch in
  parallel (`Promise.all`); Usage no longer blocks on the database
  call (recent rows fill in from the cache/background); the 10 s
  poll is skipped while the tab is hidden.
- Honest limit: the first request after ~15 min idle still takes
  ~30–60 s — the gateway sleeps on Render free. That is a free-tier
  cold start, not a bug, and no frontend or server change can fix
  it. Once warm, clicks are instant.

### Per-key free-model discovery + /v1/models + test dot (2026-11-28)

The owner adds keys (e.g. a 4th OpenRouter key) and wants to see
what each key can actually do, and what a central key offers a
client's model picker. Three pieces, one shared check:

- **Discovery** (`server/discovery.py`, registry-driven via
  `providers.py` `models_url`/`models_kind`/`models_auth`):
  on Add Key, on Verify, and on Test, the backend calls the
  provider's models endpoint WITH the decrypted key — OpenRouter
  `GET /models` keeping only ids ending in `:free`, NVIDIA NIM
  `GET /v1/models` (all), Gemini `GET /v1beta/models?key=<key>`
  keeping `generateContent` models — and stores the result on the
  key row (`discovered_models`, `models_verified_at`,
  `models_status` verified/failed/unverified, `models_error`,
  migration 004). A failed discovery NEVER blocks the add: the
  key still saves and works from its default model, and the panel
  shows the reason. The key is used server-side only, never
  logged, never returned (Gemini's key travels in the query
  string, so the URL itself never enters a message or a log).
  Discovery only stores models for a key that first validated:
  OpenRouter's `/models` is public and would list models for a
  dead key too.
- **GET /v1/models** (`server/models.py`, shared by the gateway
  and `GET /api/admin/central-key-models`): the old list returned
  deployment ids (`or-1`, `nvidia`, `gemini`) that the router
  could never resolve — asking for one answered 404 "unknown
  model or combo". The list now contains only requestable ids:
  the `chat` combo first, then its steps in fallback order
  (OpenRouter free Nemotron → NVIDIA free Llama → Gemini free
  Flash), then each active key's own `provider/model` plus its
  verified discovered models (deduped), then other combos. The
  panel's Central Key section renders this same list, so the owner
  sees exactly what AntiGravity's picker will offer.
- **Test-status dot**: Test (and Verify — it is the same live
  check) writes `test_status` + `last_tested_at` on the row, so
  the dot beside each key reflects the LAST test and persists
  across reloads: green = passed, red = failed (reason in
  `last_error`, shown as the dot's tooltip), grey = never tested
  (`test_status` 'unknown'). The write tolerates migration 004
  not having run yet (`test_status`/`last_error` are pre-004
  columns); the timestamp and models only persist once 004 runs.
  Keys added from the dashboard are unlimited per provider — the
  Render env slots (1–3) are only the startup-seed mirror, and
  discovery works for every key regardless of slot.

### Everything else

Any path that is not `/health`, `/api/admin/*`, `/v1/chat/completions`
or `/v1/models` returns a 404 JSON error. There is no proxy and no
management UI any more (LiteLLM's `/ui` went away with LiteLLM).
Clients must use `/v1/chat/completions`.

## 3. Where each 9Router rule lives

(9Router learnings: `research_notes/.../9router-learnings.md`.)

| 9Router rule | Lives in | Notes |
|---|---|---|
| Two nested loops (per-provider key loop inside cross-provider combo loop) | `router.py` `_run_combo` (outer) + `_run_provider` (inner) | Combos are rows in `combos`; a `provider/model` string is a one-step combo. |
| Error-classification table (text rules first, then status) | `error_rules.py` — `TEXT_RULES`, `STATUS_RULES` (data, not branches) | 429 → exponential backoff (2 s base, 5 min cap, 15 levels); 401/402/403/404 → fixed 2 min; unmatched 5xx/timeout → 30 s transient; request-scoped 4xx (400, context overflow) → never cools. |
| HTTP 200 with empty content triggers fallback | `router.py` `_handle_json_attempt` + `_handle_stream_attempt` (45 s peek, nothing relayed until real content) | 30 s transient lock. |
| Cooldowns are per-model locks | `model_locks` table via `store.py`; `locks.py` ladder | Lock key = (provider, model, provider_key_id). One bad model never blocks the whole key. |
| No generic quota/reset countdown exists | `quota.py` + `usage_history` | We count usage ourselves. OpenRouter reset 00:00 UTC = 05:30 IST (computed, not polled); Gemini midnight Pacific; NVIDIA has no daily cap. |
| Fill-first sequential drain (default), sticky round-robin opt-in | `router.py` `_order_keys` + `consecutive_use_count` in `provider_keys` | Round-robin is per-provider (`provider_strategies` setting), sticky limit 3. |
| Usage bookkeeping: 1 txn, 3 writes + chars/4 estimate | `store.py` `record_usage` | Per-request row + ledger snapshot upsert + lifetime counter; estimate flagged `estimated: true` with a +2000-token buffer. Counts are read from `usage_history`, never from the ledger (its merge-duplicates upsert overwrites `requests` to 1 — 2026-11-28 audit). |
| Secrets stored UNENCRYPTED in 9Router — do NOT copy | `crypto.py` + `config.py` | AES-256-GCM, key from `ENCRYPTION_KEY` env only (64 hex chars, fail-fast). Supabase never sees plaintext. |
| Rotation state in memory is lost on restart | `store.py` `SupabaseStore` | ALL state in Supabase. The only in-memory state is the 5 s /health ping cache, the chat concurrency semaphore, and the seed-retry thread (which exits after the first successful seed) — all safe to lose. |
| Log truncation + key masking | `admin_api.py` `_key_view` (`key_last4` only); `gateway.py` logs statuses, never bodies | No prompt/response logging anywhere (`--detailed_debug` is never used). |

## 4. How to add things (extension guide)

### A new provider

1. Add one entry to `PROVIDERS` in `server/providers.py`: `base_url`,
   `chat_base_url` (only if chat goes to a different base than the
   native API, e.g. Gemini's OpenAI-compat endpoint), `auth_header`,
   `validate_url`, `default_model`, `daily_limit`, `reset_clock`.
   No other file changes.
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

- Add the model to the combo steps (admin panel or `combos` table).
  No code change. A model inherits its provider's rules;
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
| Render free web service | 512 MB RAM, 750 instance-hours/month pooled, sleeps after 15 min idle | **One service, one process** — the gateway (stdlib + `cryptography`, ~32 MB RSS) is the whole service. One daemon thread retries the startup seed until Supabase answers (then exits); no worker, no cron job. LiteLLM was removed 2026-11-28 precisely because it idled over this limit. |
| Render free static site | 100 GB bandwidth/month | Admin SPA is vanilla JS, no build, no framework — a few KB. |
| Supabase free | 500 MB DB, 50k Auth MAU, pauses after 1 week idle | Usage rows are small; the hot quota read is one exact-count query per key over `usage_history`. A daily health-check (the gateway's own `/health` hit by any uptime monitor) keeps the project awake. RLS on, **0 policies** on key tables — all key access is via the service-role key, server-side only. |
| OpenRouter free | 50 req/day + 20 req/min per account; resets 00:00 UTC | Fill-first drain + self-counted daily usage (`usage_history`); a locked key is never retried before its lock expires. The router never sends a request it knows will 429. |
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
- **No LiteLLM at all** — removed 2026-11-28 (OOM on the 512 MB
  free tier); the router calls providers directly. Its `/ui`,
  virtual keys, budgets and 100+ provider normalisation are gone
  with it; none is needed for a single private user.

## 8. Verification (how this was checked)

- `python3 -m unittest discover -s server/tests -t .` — 154 tests,
  fakes only (no network, no Supabase, no live provider). They pin:
  fill-first drain, 429 → lock → fallback to key 2, empty-200
  (JSON + streaming) failover, request-scoped 400 with no lock,
  all-locked → 503 + Retry-After, daily-quota skip, usage
  recording + estimation, streaming relay + usage, auth guards,
  add-key validation/encryption, combo validation,
  settings toggle, clear-locks, crypto round-trip + tamper,
  backoff ladder, reset clocks, seed idempotency, and the core
  key-switching rule (key 1 timeout/429/empty → key 2 answers,
  across providers too). Plus the 2026-11-28 additions: central
  keys (master still authenticates; generated key authenticates;
  revoked/expired/wrong rejected; key returned once, list never
  returns it; missing-table → 503 with the migration-003 hint;
  HTTP-level auth on /v1/models) and the extra env seed slots
  (NVIDIA_API_KEY_2, GEMINI_API_KEY_2 → own deployments,
  priorities 2 within their provider). Plus the Render env-var
  mirror (28 tests): slot allocation (reuse same value, next free
  slot, all-full never overwrites, legacy unnumbered = slot 1),
  GET-merge-full-PUT (the PUT body always carries every
  pre-existing var incl. LITELLM_MASTER_KEY — a partial PUT is
  never sent), Render-down → add/delete still succeed with a
  `render_sync: "failed"` field, delete removes only the
  exact-value match, disabled/skipped states never call Render,
  and no returned message ever contains a key value or the API
  token. Plus the seed duplicate guard: an env key whose exact
  value already has a dashboard row is skipped (same-last4-but-
  different-value still seeds — the check is decrypt-compare).
  Plus per-key free-model discovery + /v1/models + test dot
  (32 tests): OpenRouter `:free` filtering, NVIDIA/Gemini/custom
  parsing, HTTP/network/malformed failures never raise, no key
  value in any result; the models list is the fallback chain
  first (chat → Nemotron → Llama → Flash), contains only
  requestable ids (no deployment ids), dedupes verified
  discovered models and excludes unverified/failed/disabled
  ones; add attaches discovery and still succeeds when discovery
  crashes or migration 004 has not run (with the 004 hint);
  Verify refreshes models and marks an invalid key failed; Test
  writes test_status + last_tested_at and the dot fields survive
  a reload; a never-tested key reads 'unknown'; the
  central-key-models endpoint returns the ordered list; and the
  live HTTP server answers GET /v1/models with the chain first
  (401 without a central key).
- End-to-end HTTP test (ephemeral, `/tmp/e2e_local.py`): real
  gateway server against a mock upstream over HTTPS — health,
  central-key valid/invalid, `/v1/models`, non-stream chat with
  key-1 429 → key-2 answer, streamed chat with key-1 empty
  stream → key-2 answer, usage recording. 6/6 pass.
- `python3 -m py_compile` on all `server/` files; `node --check`
  on `admin/app.js`; YAML parse of `litellm_config.yaml` (inert,
  kept as rollback) and `render.yaml`; migrations 001 + 002 + 003
  applied in order on local PostgreSQL 16 (003 re-run idempotent);
  secret grep over the repo (placeholders only).
- Admin-panel latency: measured with a 120 ms simulated Supabase
  round-trip per store call (`/tmp/perf_measure.py`, real
  `AdminAPI.dispatch` in-process) — before/after in §2 above.
  The 120 ms figure is a model (live /health from the VM takes
  0.68–1.08 s including the egress proxy; Render → Supabase
  direct is typically 50–150 ms).
