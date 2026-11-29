# lite-llm — private, free, self-hosted API key gateway

One central API key. Many upstream providers behind it. When one key
hits its limit, the gateway falls back to the next — automatically.

```
client --(1 central key)--> lite-llm --> OpenRouter key 1 / 2 / 3
                                     --> NVIDIA NIM
                                     --> Gemini Flash
                                     --> custom provider (admin-added)
                                     --> Grok (paid, OFF by default)
```

Clients ask for a logical model (`chat`) and never learn which provider
served the request. The admin panel (private, email + password) is a
single static page: login first, then Overview with keys at a glance
(how many keys, per-key status / last-4 / daily limit vs used, auto-
refreshing), API Keys (add / test / enable / disable / rotate /
delete), Providers & Fallback (the 5 providers, the `chat` chain
visualised, per-model locks), Usage (today / 24h / 7d / 30d, by
provider / model / key, recent requests), Database (read-only browse
of all 8 tables with row counts), Settings (paid Grok toggle, daily
budget) and Central Key (create dashboard-generated central keys, or
find the master key in Render). It lets
the admin add keys and custom providers with no restart. Full key
values are never displayed — only last-4 (a newly created central
key is shown exactly once, at creation).

**Private by design:** this repo is PUBLIC (since 2026-11-28) but holds
gateway config only, never secrets — no API key, token or password is
ever committed. The config still describes whose keys are pooled, and
the panel uses Supabase Auth for the owner and owner-issued guest logins.

## The free stack ($0, no card)

| Layer | Choice | Free tier |
|---|---|---|
| Gateway engine | **Minimal proxy** (stdlib Python + `cryptography` only, ~32 MB RSS) | Direct OpenAI-compatible calls to OpenRouter, NVIDIA NIM, Gemini (OpenAI-compat endpoint), Grok + generic custom-provider path; fallback engine is our own router (`server/router.py`) |
| Host | **Render Blueprint** (`render.yaml`) — 1 free web service + 1 free static site | 512 MB RAM, 750 instance-hours/month pooled (ONE service only), spins down after 15 min idle (~30–60 s wake), no card |
| Database + Auth | **Supabase Free** (Postgres + Auth) | 500 MB DB, 50,000 Auth MAU, no card; project pauses after 1 week idle (daily health-check keeps it awake) |
| Key storage | App-layer **AES-256-GCM** (`ENCRYPTION_KEY` in backend env only) | Supabase never sees a plaintext key |

## What you actually get for free (verified 2026-11-28)

| Provider | Allowance | Notes |
|---|---|---|
| OpenRouter × 3 accounts (1 own + 2 friends') | **50 req/day + 20 req/min per account = 150/day total** | Limit is per ACCOUNT, not per key. Resets 00:00 UTC = 05:30 IST. |
| NVIDIA NIM (own key) | **40 req/min, no published daily cap** | The strongest free leg — the workhorse once OpenRouter is spent. |
| Gemini Flash (own key) | **~20 req/day, ~5 req/min** (verify live in AI Studio) | Small and repeatedly cut. Reset midnight Pacific. |
| Custom provider | Whatever that provider allows | Admin-added: name + base URL + key. |
| Grok (xAI) | **NO free tier — prepaid only** | Disabled by default. Enable only if funded + admin toggle on. |

## Setup

### 1. Supabase project (new accounts for this gateway)

1. Create a project at https://supabase.com (free, no card).
2. In the SQL editor, run `supabase/migrations/001_gateway.sql`,
   then `supabase/migrations/002_gateway.sql`, then
   `supabase/migrations/003_gateway.sql`, then
   `supabase/migrations/004_gateway.sql`, then
   `supabase/migrations/005_guests.sql` **in order**. Apply 005 before deploying
   this version of the gateway: it adds guest ownership columns and request
   trace columns used on every chat request. 001 creates
   `provider_keys`, `model_locks`, `usage_history`, `usage_ledger`,
   `combos` and `admin_settings`; 002 adds the `providers` and `admins`
   tables plus key metadata columns — with RLS on and **no policies
   for `anon`/`authenticated`** — the frontend never queries these
   tables directly. 003 adds `central_keys` (dashboard-generated
   central API keys; RLS on, no policies, service-role only). The
   gateway works without 003 (the master key keeps working), but the
   panel's "Create Central API Key" button returns a clear error
   telling you to run it until you do. 004 adds the per-key
   free-model discovery columns (`discovered_models`,
   `models_verified_at`, `models_status`, `models_error`) and
   `last_tested_at` (the test-status dot). The gateway tolerates
   004 not having run yet — adds and tests still work, and the
   panel says the columns are missing — but discovered models and
   test timestamps are not persisted until you run it.
   Migration 005 keeps existing keys in the owner pool (`owner_user_id` is
   NULL); it adds invite-only guest accounts and per-request diagnostics.
3. Create the ONE admin user: Authentication → Users → Add user
   (custom email + password). Then, in the SQL editor, register them:
   `insert into public.admins (user_id, email) values ('<the user's
   UUID from Auth>', '<their email>');` (see 002_gateway.sql for the
   commented setup SQL). Then turn OFF **"Allow new users to sign
   up"** (Authentication → Providers → Email). Hiding a signup
   button is not enough — anyone with the anon key can call signup
   directly if the toggle is on.
4. Copy the project URL, anon key, service-role key and the
   **session pooler** connection string
   (`postgres://postgres.<ref>:<password>@aws-<region>.pooler.supabase.com:5432/postgres`).
   Use the pooler, not the direct IPv6 URL and not transaction mode (:6543).

### 2. Render Blueprint

1. Push this repo to GitHub (private).
2. Render Dashboard → New → Blueprint → connect the repo.
   `render.yaml` creates both services together. **Note:** Render's
   Blueprint API (`POST /v1/blueprints`) rejects the call with
   `400 "repo is required"` even when the repo is sent, so deploy
   through the dashboard instead — the deep link works:
   `https://dashboard.render.com/new/blueprint?repo=https://github.com/tsorgs9692/lite-llm`
   (connect GitHub if asked, then apply).
3. Set the env vars in the Render dashboard (see `.env.example` —
   **never commit a real `.env`**). `LITELLM_MASTER_KEY`,
   `LITELLM_SALT_KEY` and `ENCRYPTION_KEY` are generated for you;
   set `LITELLM_SALT_KEY` before the first DB write (it cannot be
   changed afterwards). `ENCRYPTION_KEY` must be 64 hex chars
   (32 bytes) — the gateway refuses to start without it.
4. No admin-frontend env vars are needed: the panel self-configures.
   Its `config.js` defaults to the public gateway URL, and on load it
   fetches the Supabase URL + anon key from the gateway's public
   `GET /api/admin/config` (anon key only — it can only authenticate).
   (`GATEWAY_API_URL` / `VITE_API_URL` in `render.yaml` / `.env.example`
   are legacy leftovers from before self-configuration; the panel no
   longer reads them.)

### 3. Add keys (from the admin panel)

1. Open the admin site, sign in with the Supabase admin email + password.
2. Add each key: provider → label → paste key. The backend validates
   it live against the provider before storing anything
   (OpenRouter: `GET /api/v1/key`; NVIDIA: `GET /v1/models`;
   Gemini: quota check; Grok: `GET /v1/models` — also reveals
   whether credits exist). Invalid key → rejected, nothing stored.
3. The key gets one small real response probe. If it responds, it joins
   rotation immediately; otherwise it stays disabled for review. No restart
   or redeploy is needed.
   One provider can have several keys: add each one with its own
   label (the panel groups the list by provider). Keys are tried in
   priority order within a provider. Note the honest limit: a second
   key on the **same account** adds failover, not capacity — OpenRouter
   50/day and Gemini ~20/day are per account, not per key. Extra keys
   only add requests when they belong to different accounts. Env-based
   keys are seeded at startup too: `OPENROUTER_API_KEY_1/2/3`,
   `NVIDIA_API_KEY` (+ `_2`/`_3`), `GEMINI_API_KEY` (+ `_2`/`_3`).
   **Render mirror (2026-11-28):** a key added here is ALSO saved
   automatically as a Render env var on `lite-llm-gateway`
   (`OPENROUTER_API_KEY_1/2/3`, `NVIDIA_API_KEY[_2/_3]`,
   `GEMINI_API_KEY[_2/_3]`, `XAI_API_KEY` — same value reused if
   already there, else the next free numbered slot; nothing is
   overwritten when all 3 slots are full). Supabase stays the source
   of truth: if the mirror fails, the key still works immediately
   and the panel shows a clear warning. Deleting a key removes its
   Render var too, but only when the value matches exactly.
   One-time setup: add your Render API key as the `RENDER_API_KEY`
   env var on `lite-llm-gateway` (Render dashboard → Account
   Settings → API Keys). Without it the mirror stays off and the
   panel says so. Note: changing env vars redeploys the gateway
   (~30–60 s cold start on the free tier).
   **Model response checks:** a provider's model list is only a candidate
   list. Adding a key sends one tiny real chat probe to its default model.
   If it does not return usable text, the new key is saved **disabled** so
   it cannot break routing. Click **Models** to see working/failed/untested
   separately; **Test next 3 responses** probes a bounded batch. Each probe
   uses a provider request. Paid and custom providers are never automatically
   probed. Only discovered extras with a successful response are advertised
   to clients. **Test dot:** the
   dot before a key's label is its last test result — green =
   passed, red = failed (hover for the reason), grey = never
   tested. It is stored on the key row, so it survives reloads.
4. Central keys — the key(s) clients use. The value of the
   `LITELLM_MASTER_KEY` env var (Render dashboard → Environment)
   always works, as the break-glass key. You can also create
   additional central keys from the panel: **API Keys → Create
   Central API Key** (name it per client — AntiGravity, phone, curl).
   The full key is shown **once**, in a warning box — copy it then;
   it is never shown again and only its SHA-256 hash + last4 are
   stored. Each key can be revoked on its own. Design + provider
   research: `docs/api-keys-design.md`.

### Invite a friend to a personal workspace

After migration 005, sign in as the owner and open **Settings → Personal
workspaces**. Enter the friend's email and create a login. The panel shows
a generated password once; copy it and share it privately. No email is sent
and public registration remains disabled. The friend signs in on the same
admin page, adds their own upstream key, creates their own central key, and
uses that key in their client. Their requests route only through their own
keys; owner keys are never part of the friend's fallback chain, and friend
keys never enter the owner's chain. The owner can disable the friend's login
and central-key access immediately from Settings. The friend can manage only
free-tier providers; global settings, paid controls and the Database browser
are unavailable to personal accounts.

### 4. Use it

Point any OpenAI-compatible client at the gateway:

```bash
curl https://lite-llm-gateway.onrender.com/v1/chat/completions \
  -H "Authorization: Bearer <central-key>" \
  -H "Content-Type: application/json" \
  -d '{"model": "chat", "messages": [{"role": "user", "content": "Hello"}]}'
```

Works with AntiGravity's custom-provider setting too (base URL +
central key). Note: the gateway sleeps after 15 min idle on Render
free — the first request after that takes ~30–60 s.

`GET /v1/models` (with a central key) lists what a client can
actually request: the `chat` combo first, then its fallback steps
in order (OpenRouter free Nemotron → NVIDIA free Llama → Gemini
free Flash), then each key's own model plus its verified discovered
free models. The panel's **Central Key** section shows the same
list, so you can see exactly what AntiGravity's model picker will
offer. Send any listed id as `model` in a chat request; `chat`
runs the whole fallback chain.

## How the gateway is wired (one service, one process)

Render free gives ONE web service, so the admin backend and the
router run **inside the same service as the upstream client** —
there is no second web service, worker or cron job. The
container's entrypoint is the supervisor (`python3 -m
server.supervisor`, see `Dockerfile`): it binds `$PORT`
immediately and serves the gateway (router + admin backend +
direct upstream calls). The gateway is the front door — every
client request arrives there first:

```
client --> gateway ($PORT) --> router (fallback engine, Supabase state)
                              --> upstream provider API (direct, per key)
           gateway ($PORT) --> /api/admin/* (thin admin backend)
           gateway ($PORT) --> everything else: 404 JSON
```

Why the minimal proxy and not LiteLLM: the LiteLLM Proxy was
the original engine, but it idles at ~533 MB with no DB and
~586 MB with Postgres — over the 512 MB Render free tier — so
the deploy was OOM-killed before LiteLLM ever bound a port
(2026-11-28). The minimal proxy measures ~32 MB RSS, keeps the
same fallback engine, admin API and Supabase storage, and drops
only LiteLLM's extras: its `/ui`, virtual keys/budgets/spend UI,
100+ provider normalisation, Prometheus/callbacks and MCP
gateway. None of those is needed for a single private user.
`litellm_config.yaml` is kept in git for a week as a rollback,
not in the image.

Why a sidecar-in-one-service and not a separate service: the free
tier's 750 hours/month are pooled across services, a second service
would double the idle-time burn and the cold-start pain, and the
gateway needs the master key on localhost anyway. Full layer map,
request data-flow and extension points: [`ARCHITECTURE.md`](ARCHITECTURE.md).

### Local development

```bash
# 1. The gateway, in-memory store (no Supabase, no secrets needed):
python3 -m server.gateway_dev
#    -- or with Supabase: set SUPABASE_URL + SUPABASE_ANON_KEY +
#       SUPABASE_SERVICE_ROLE_KEY + ENCRYPTION_KEY (64 hex chars).

# 2. Tests (no network, no Supabase, no live provider):
python3 -m unittest discover -s server/tests -t .
```

## How fallback works

See [`docs/fallback-design.md`](docs/fallback-design.md) for the full
rules (taken from the 9Router reverse-engineering) and
[`ARCHITECTURE.md`](ARCHITECTURE.md) for where each rule lives in
the code. Short version:

- **Two nested loops:** all keys for ONE provider are tried before the
  chain advances to the next provider.
- **Fill-first, not round-robin:** OpenRouter key 1 absorbs everything
  until it locks, then key 2, then key 3. That is normal.
- **Error table:** 429 → exponential backoff (2 s base, 5 min cap);
  401/402/403/404 → fixed 2 min lock; unmatched 5xx/timeout → 30 s.
  **Request-scoped 4xx (400, context overflow, bad param) never cools
  the key** — the chain advances, but the key stays healthy.
- **HTTP 200 with empty content also triggers fallback** (stream is
  peeked for real content before anything is relayed).
- **Cooldowns are per-model locks**, not per-account: one bad model
  never blocks the whole key.
- **Quota is counted by us** (`usage_history`): OpenRouter/NVIDIA/Gemini
  expose no reset countdown. OpenRouter resets 05:30 IST (computed,
  not polled).

## Admin panel

Single-page app in `admin/` (plain HTML/JS, no build step), served as
the Render static site. **Login first:** the login screen is the only
thing visible until a Supabase Auth sign-in succeeds (GoTrue REST, no
SDK; the token lives in memory only). After login the Overview shows
keys at a glance — how many keys are installed, and a per-key list
(deployment, provider, status, last-4, daily limit vs used) — loaded
live from the backend and auto-refreshed every 10 s, with a loading
state while fetching and an error banner if the backend is
unreachable. Other pages: API Keys (add / test / enable / disable /
rotate / delete, custom-provider form, **Create Central API Key**
with show-once key + per-key revoke), Providers & Fallback (the 5
providers, the `chat` chain visualised, per-model locks), Usage
(today / 24h / 7d / 30d, by provider / model / key, recent requests),
Database (read-only browse of all 8 tables with row counts — the
9th table, `central_keys`, is deliberately excluded: the browser
renders every column except `encrypted_key`, and key hashes have
no business being displayed; central keys are managed only through
API Keys),
Settings (paid Grok toggle, central-key daily budget) and Central Key
(where to find the one client key in Render). The panel self-
configures: it fetches the Supabase URL + anon key from the
gateway's public `GET /api/admin/config` (anon key only), so no
frontend env vars are needed. Full key values are never displayed —
only last-4. **Speed:** each section shows its cached data instantly
on click (stale-while-revalidate) and refreshes in the background
("refreshing…" in the topbar); section endpoints run in parallel on
the server (the Database view was 16 sequential round-trips, now one
parallel wave). The 10 s poll skips hidden tabs. The first request
after 15 min idle still takes ~30–60 s — the gateway sleeps on
Render free, and no frontend trick can fix that.

**Status: built and unit-tested (154 tests, see `server/tests/`).**
The `/api/admin/*` endpoints are served by the gateway's thin admin
layer (`server/admin_api.py`, JWT + admins-table check on every
call; plaintext keys are never returned — `key_last4` only). The
panel itself cannot be fully exercised until the one admin user is
registered (README §1 step 5) — until then every admin call gets
403 with a setup hint.

## Honest risks — read before taking friends' keys

### The OpenRouter pooling risk (ToS, grey area leaning against)

Pooling friends' keys exists *to circumvent* OpenRouter's per-account
use limit. The friends consented — but consent between friends is not
permission from OpenRouter:

- **§7(3)** bans creating "multiple accounts as a single user, for
  purposes of bypassing or circumventing use limits". Three real users
  is not literally "a single user", but the *purpose* is circumvention
  in substance.
- **§3.2** makes each friend liable for ALL activity under their key
  and requires them to keep credentials confidential. Handing a key to
  this gateway breaches that duty in spirit, and OpenRouter may
  suspend/revoke credentials it believes are shared.
- **§7(4)** bans reselling API access (not triggered — nothing is sold),
  and §4.4 says credits are non-transferable between accounts.
- OpenRouter's limits doc warns: *"Making additional accounts or API
  keys will not affect your rate limits, as we govern capacity globally."*
  Whether they correlate distinct accounts from one gateway IP is
  **unverified** — treat it as a live risk, not a settled fact.

**Realistic worst case:** the friends' keys (and possibly accounts)
get suspended/revoked — not a lawsuit. Each friend can also revoke
at any time, instantly shrinking the pool. **Tell the friends this
plainly before taking their keys.** They stay liable for everything
sent under their key, including prompts they never wrote.

The user's own NVIDIA/Gemini/Grok keys carry no pooling issue. Even
if the OpenRouter pool had to be dropped, the gateway still works.

### Security risk of holding other people's keys

This server becomes a single point of failure for 6 credentials.
Mitigations in place: keys AES-256-GCM encrypted (never plaintext —
9Router stores them unencrypted; we do not copy that), admin panel
not public, TLS via Render, per-key credit limits where the provider
offers them, no prompt/response logging by default, friends can revoke
instantly. **Grok is the sharpest edge:** it is the only provider
where a leaked key directly spends real money — keep a low balance /
spend cap, and keep it behind the paid-fallback toggle.

### Practical limits

- Free models rotate; a gateway pinned to one `:free` model breaks
  when it leaves the free list. Upstream 429s dominate (~25% of
  free-model requests failed upstream in independent testing even
  under the account limits) — key rotation cannot fix that.
- Render free sleeps; Supabase free pauses after a week idle.
- Gemini's free quota has been cut repeatedly — treat it as provisional.

## The $10 alternative (honestly better for most people)

One $10 one-time credit purchase on a single OpenRouter account raises
that account to **1,000 free requests/day permanently** — ~7× the
150/day from pooling 3 unfunded accounts, with zero ToS risk, zero
friends involved and zero infrastructure. NVIDIA NIM alone (40/min,
no daily cap) may already cover more daily volume than the whole
OpenRouter pool. If the goal is reliable daily use rather than a $0
experiment, do that instead.

## What is NOT in this scaffold (deliberate)

- RTK-style token compression, Caveman/Ponytail prompts, smart/fusion
  combos — phase 2, only after the core gateway works. The hooks for
  them exist (`server/hooks.py`, `server/router.py` returns 501 for
  smart/fusion) — see `ARCHITECTURE.md` §"Phase-2 extension points".
- Any real keys, tokens or passwords — placeholders only, everywhere.
  `grep` the repo before every commit if you are unsure.

## Repo layout

```
README.md                  this file
ARCHITECTURE.md            layers, data-flow, where each 9Router rule lives,
                           how to add a provider/model/rule, free-tier limits
litellm_config.yaml        INERT since 2026-11-28 (LiteLLM removed);
                           kept in git for a week as a rollback only
render.yaml                Render Blueprint: free web service + static site
Dockerfile                 python:3.12-slim + gateway server (pip install
                           cryptography only)
.env.example               every variable as a placeholder (never commit .env)
supabase/migrations/       001_gateway.sql — provider_keys, model_locks,
                           usage_history, usage_ledger, combos, admin_settings
                           002_gateway.sql — providers, admins, key metadata
                           003_gateway.sql — central_keys (dashboard-generated
                           central API keys; SHA-256 hash + last4 only)
                           004_gateway.sql — per-key free-model discovery
                           columns + last_tested_at (test-status dot)
docs/api-keys-design.md    how major providers design API keys (OpenAI,
                           Anthropic, Stripe, GitHub, Supabase, Cloudflare,
                           OpenRouter) and the decisions taken for this
                           gateway — including multi-key per provider
server/                    gateway server (stdlib + cryptography only):
                           gateway.py (front door), supervisor.py (entrypoint),
                           gateway_dev.py (local dev), router.py (fallback
                           engine), upstream.py (direct provider calls),
                           admin_api.py, providers.py, error_rules.py,
                           quota.py, locks.py, store.py, supabase_client.py,
                           crypto.py, config.py, seed.py, render_sync.py
                           (dashboard → Render env-var mirror),
                           discovery.py (per-key free-model discovery),
                           models.py (GET /v1/models list builder),
                           hooks.py (phase-2 extension point), tests/
admin/                     private admin SPA (config.js, index.html, app.js)
docs/fallback-design.md    9Router-derived routing rules the router implements
.gitignore                 .env, node_modules, dist, *.db, ...
```

## Sources

Full research report (limits, hosting, ToS quotes, provider numbers):
`research_notes/openrouter-key-gateway-free-20261128-1033/report.md`.
9Router reverse-engineering (fallback state machine, error table,
cooldowns, usage bookkeeping): `.../9router-learnings.md`.


## Gemini free model checks

The Gemini models endpoint lists paid, preview, image, audio, and other generation models; the gateway only treats documented free chat models as candidates. The current default is `gemini-3.8-flash`. Google manages daily quotas by project and model, so the dashboard does not show a fixed Gemini per-key daily limit. The gateway applies conservative local RPM guardrails (10 RPM for standard Flash, 15 RPM for Flash-Lite); Google AI Studio's project/model rate-limit page remains authoritative, and Google can still return 429s.
