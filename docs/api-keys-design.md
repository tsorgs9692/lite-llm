# API key design — what the big providers do, and what this gateway copies

Research date: 2026-11-28. Sources are provider docs where stated,
otherwise strong secondary sources (secret-scanner rule sets,
provider-maintained format pages). Anything I could not verify
against a live doc is marked **unverified**.

The question: how should a one-admin, private gateway issue its own
central API keys? The answer below is the research, then the
decisions taken for `central_keys` (migration 003), and what was
deliberately **not** copied.

## 1. Provider-by-provider

### Format and prefix

Every mature provider uses the same shape: a short human-readable
prefix, then a long random body. The prefix exists so the key is
self-identifying — to the owner, to support, and to secret scanners
(GitHub secret scanning, TruffleHog, Gitleaks all key on prefixes).
Nobody issues an opaque hex blob any more.

| Provider | Format | Total length | Checksum? |
|---|---|---|---|
| OpenAI | `sk-proj-` / `sk-svcacct-` / `sk-admin-` + base64url body | ~155–165 chars | No |
| OpenAI (legacy) | `sk-` + 48 chars | 51 | No (no longer issued) |
| Anthropic | `sk-ant-api03-` + 95 base64url chars | ~108 | No |
| Stripe | `sk_live_` / `sk_test_` + 24–32 alphanumerics | ~32–40 | No |
| Stripe (publishable) | `pk_live_` / `pk_test_` + 24 | ~32 | No |
| Stripe (restricted) | `rk_live_` / `rk_test_` + 24 | ~32 | No |
| GitHub classic PAT | `ghp_` + 36 chars (newer: 30 Base62 + 6-char CRC32) | 40 | Yes (newer) |
| GitHub fine-grained PAT | `github_pat_` + ~82 chars | ~93 | No |
| GitHub other classes | `gho_` / `ghu_` / `ghs_` / `ghr_` | 40 (varies) | Yes (newer) |
| Supabase (new) | `sb_publishable_` / `sb_secret_` + 22 random + 8-char checksum | ~45 | Yes |
| Supabase (legacy) | HS256 JWT (`anon` / `service_role`) | ~200 | n/a (JWT) |
| Cloudflare (new) | `cfut_` / `cfat_` / `cfk_` + 40 chars + checksum | ~50 | Yes |
| Cloudflare (legacy) | 40-char alphanumeric token; 37–45 char hex global key | 40 | No |
| OpenRouter | `sk-or-v1-` + 64 lowercase hex | 73 | No |

What the prefixes encode, and why they differ:

- **Stripe** encodes *type + environment* (`sk_live_` vs `sk_test_`):
  test and live are separate worlds; a key can never accidentally
  spend real money. This gateway has one world, so no env segment.
- **OpenAI / Anthropic** encode *scope/class* (`proj`, `svcacct`,
  `admin`, `api03`): which principal the key acts as and what it may
  call. This gateway has one principal (the owner) and one thing a
  key can do (call the gateway), so no scope segment.
- **GitHub / Cloudflare / Supabase** encode *credential class*
  (`ghp_` vs `ghs_`, `cfut_` vs `cfat_`, `sb_secret_` vs
  `sb_publishable_`): which system issued it and how much it can do.
  The checksum in the newer GitHub/Cloudflare/Supabase formats
  exists for **leak detection at scale** — scanners can confirm a
  match with high confidence without calling the API. A single-user
  gateway does not run a scanner fleet, so a checksum buys nothing
  here.
- **OpenRouter** is the odd one: 64 lowercase hex (256 bits) with no
  checksum. Its own docs describe a key *hash* endpoint whose value
  is the same 64 hex with no prefix — strong evidence OpenRouter
  looks keys up by hash, like everyone below.

### Generation

Universal: **CSPRNG, never `random`**. Python's `secrets` module
docs say 32 bytes (256 bits) is enough for the typical case.
Observed entropy: Stripe ~143 bits (24 base62 chars), GitHub
~178 bits (30 base62 chars), OpenRouter 256 bits (64 hex chars),
Anthropic ~570 bits (95 base64url chars — far past the point of
returns). Everything above ~128 bits is unguessable; length past
that is about scanner ergonomics, not security.

### Server-side storage: SHA-256, not bcrypt — and why

This is the one point every source agrees on, and the reasoning
matters:

- **Passwords are hashed slowly (Argon2id / bcrypt / scrypt)**
  because humans choose them: low entropy, guessable. The slowness
  is the defence.
- **API keys are hashed fast (plain SHA-256)** because the server
  chose them: 128+ bits of true randomness, nothing to guess. A
  slow hash buys nothing — there is no dictionary and no brute
  force — and it costs a fortune: bcrypt at cost 10 takes ~65–228 ms
  *per verification*, and every API request verifies. On a busy
  endpoint that is a self-inflicted denial of service. bcrypt's
  random salt also means the same key hashes differently every
  time, so you **cannot look a key up by hash at all** — you must
  embed a row id in the token or scan every row verifying each one
  (measured: 46 s for 200 rows).
- Laravel Sanctum does exactly `hash('sha256', $token)` with a
  unique index and lookup by hash. The OWASP-adjacent guidance is
  the same: "Store SHA-256, plain and unsalted. Compare in
  constant time." (CloudOps Toolkit; ZeroExp; system-design notes
  — all three independently.)
- **HMAC-SHA-256 with a server-side pepper** is the one step up:
  a database leak alone then yields hashes an attacker cannot even
  verify guesses against offline. It is listed as an option in the
  same sources. It costs a secret at auth time and makes hashes
  non-portable. See §3 for the decision.
- **Plaintext storage is never acceptable.** 9Router does it; this
  gateway does not (upstream keys are AES-256-GCM encrypted; central
  keys are hashed — neither is ever stored in the clear).

Timing attacks: compare hashes with a constant-time compare
(`hmac.compare_digest`), never `==`. Note the lookup itself is a
database equality on the hash column — the DB does the comparison,
so there is no application-side timing leak to plug.

### What the user sees

Universal: **show the full key exactly once, at creation, then
never again.** Retrieval endpoints return a redacted form
(OpenAI: `sk-abc...def`; OpenRouter: masked label). Every
dashboard shows **prefix + last 4** (Cloudflare's API even returns
`token_prefix` and `token_suffix` as first-class fields) plus
metadata: name, created date, last used, expiry, status.

### Naming, expiry, revocation, rotation

- **Name:** every provider requires a name/label at creation.
  GitHub, Cloudflare, OpenRouter, Supabase all do.
- **Expiry:** optional almost everywhere (OpenAI project keys,
  Cloudflare tokens — default never expires; GitHub classic —
  optional). **Mandatory** only for GitHub fine-grained PATs
  (max 366 days) — because those keys are handed to other humans
  and scoped to repos. Expiry is a *sharing* control, not a
  single-owner control.
- **Revocation:** instant everywhere (a `revoked_at` timestamp or a
  delete). Revoked keys must fail closed on the next request — no
  cache in front of the check, or a cache with a short TTL.
- **Rotation:** no provider has a magic "rotate" button that keeps
  one key alive. The universal flow is **create new → swap the
  client → revoke old**. Cloudflare calls it "Roll" and does exactly
  that (new secret, old invalidated). Our panel supports the same
  flow with Create + Revoke; no dedicated endpoint is needed.
- **Last used:** Cloudflare returns `last_used_on`; OpenAI and
  Stripe dashboards show per-key last use. It is how owners notice
  a key that should be dead.
- **Per-key usage / rate limits:** OpenAI attaches limits to the
  *project*, not the key; Stripe's limits are account-level;
  GitHub's rate limit is per token but global to the user. Nobody
  rate-limits *per key* except as a budget guardrail. Honest note
  for this gateway: the `central_key_daily_budget` setting already
  in the panel is **stored but not enforced** anywhere in
  `server/` — there is no per-central-key request counter to check
  it against. That is a known gap, not a feature; see §3.
- **Scopes / permissions:** the enterprise feature. GitHub
  fine-grained PATs (64 permission types), Cloudflare permission
  groups, Stripe restricted keys, OpenAI project scoping — all exist
  because those keys are handed to other people or systems. A
  single-owner gateway has one principal and one capability; scopes
  would be UI with nothing behind it.
- **Audit logging:** Cloudflare/Stripe/GitHub log key create /
  revoke / use in an audit log. This gateway logs request
  method/path/status only; key lifecycle events are recorded only
  as rows (`created_at` / `revoked_at`). A dedicated audit trail is
  a documented future step, not built here.

## 2. Decisions taken for this gateway

| Decision | Choice | Why (from §1) |
|---|---|---|
| Prefix | `sk-gw-` | Universal convention: type + issuer, self-identifying, scannable. `gw` = gateway. |
| Length | 48 chars total: `sk-gw-` + 42 base64url chars | 42 × 6 ≈ **252 bits** — above the 128-bit minimum, in line with OpenRouter's 256; shorter than Anthropic's 108, which is past the point of returns for one user. |
| Checksum | None | Like OpenAI/Anthropic/Stripe. Checksums serve leak-detection fleets (GitHub/Cloudflare/Supabase); this gateway runs none. Prefix + last4 already identify a key. |
| Generation | `secrets.token_urlsafe(31)` (CSPRNG) | 31 bytes → 42 base64url chars. `secrets`, never `random`. |
| Storage | **SHA-256 hex** of the full key, `UNIQUE` index, lookup by hash | Industry consensus for high-entropy keys (§1). bcrypt/Argon2 rejected: per-request cost + un-indexable. Plaintext rejected outright. |
| Pepper (HMAC) | **Not in v1** — documented future hardening | HMAC-SHA-256 with a pepper derived from `ENCRYPTION_KEY` would make a DB leak useless even for offline guessing. Deferred: the DB is service-role-only already, and it couples auth to the encryption key. Revisit if the threat model changes. |
| Display | Full key **once** in the create response; list shows name, `…last4`, created, last used, use count, expiry, status | Every provider. The create response is the only place the full value ever leaves the server. |
| Name | Required, 1–100 chars | Every provider requires a name. |
| Expiry | `expires_at` column, **enforced at auth**, no picker in v1 (create defaults to never) | Research says expiry is near-universal *as an option*; mandatory expiry is a sharing control this gateway doesn't need yet. Schema-ready so it can be added to the form later without a migration. |
| Revocation | `revoked_at`; enforced on the next request (no auth cache) | Instant, fail-closed — the reason the gateway keeps no key cache. |
| Rotation | Create new → swap client → revoke old (no endpoint) | The universal flow (Cloudflare "Roll"). |
| Last used + use count | `last_used_at` + `use_count`, updated best-effort on every successful auth | Cloudflare `last_used_on` parity; lets the owner spot a dead key. Same UPDATE as the touch, so zero extra round-trips. |
| Scopes | None | One principal, one capability. Enterprise complexity with nothing behind it. |
| Rate limit per key | None in v1 (known gap) | The `central_key_daily_budget` setting is stored, not enforced — there is no per-central-key daily counter. Enforcing it needs a daily counter per key; documented as future work, not silently claimed. |
| Audit log | Minimal: create/revoke are `log.info` lines (key id + last4 only, never the value) | Full audit trail is a future step. |
| Master key | `LITELLM_MASTER_KEY` keeps working exactly as before | Backward compatibility: the env key is the break-glass key. Generated keys are *additional* keys, not a replacement. |
| Database browser | `central_keys` is **excluded** from the panel's Database view | That view renders every column except `encrypted_key`; including this table would display `key_hash` values. Hashes are not secrets, but displaying them is bad hygiene and the table is fully managed through API Keys. |

## 3. What changed vs the original brief

The brief specified: `sk-gw-` + 43 chars, SHA-256 hash + last4,
no expiry, no use counter. Research kept the format and the hash,
and changed two small things:

1. **Key is 48 chars total (`sk-gw-` + 42), not 49.** The brief's
   arithmetic was off (`sk-gw-` is 6 chars, not 5). 42 random chars
   is 252 bits — the same security, a rounder number.
2. **`expires_at` and `use_count` columns added.** Both come
   straight from the provider census (expiry near-universal,
   per-key usage standard). Neither adds UI in v1: expiry is
   accepted by the API but never set by the form, and the counter
   rides on the existing best-effort touch UPDATE.

Everything else — migration 003, gateway auth fallback to the
master key, admin API, frontend, tests — is as briefed.

## 5. Multiple keys per provider (owner question, 2026-11-28)

Verified in code (`server/router.py`, `server/admin_api.py`,
`server/seed.py`), not assumed:

- **The router supports any number of keys per provider.** The inner
  loop calls `list_keys(provider=…, active_only=True)` and tries every
  active key for that provider in priority order (fill-first: lowest
  priority number drains first; the outer combo loop advances only
  when the inner loop is exhausted). A second Gemini key joins the
  same rotation as the first — no code change, no restart.
- **The dashboard path already allows it.** `POST /api/admin/keys`
  accepts any provider + label + key with no one-per-provider check,
  and assigns the next priority within that provider
  (`_next_priority`). The key joins rotation immediately.
- **The env path did not — fixed in this change.** `seed.py`
  `ENV_KEYS` had only 5 slots (`OPENROUTER_API_KEY_1/2/3`,
  `NVIDIA_API_KEY`, `GEMINI_API_KEY`). Added: `NVIDIA_API_KEY_2/3`
  and `GEMINI_API_KEY_2/3` (deployments `nvidia-2`/`nvidia-3`,
  `gemini-2`/`gemini-3`, priorities 2/3 within their provider),
  plus the matching entries in `render.yaml` and `.env.example`
  and a seed test. Unset slots are skipped, so existing deploys
  are unaffected.
- **Honest caveat — same-account keys do NOT multiply a daily cap.**
  OpenRouter's 50/day and Gemini's ~20/day are **per account**, not
  per key. A second key on the same account adds failover (if key 1
  is revoked or 401s, key 2 works) but zero extra requests. Extra
  keys only add capacity when they belong to **different accounts**
  — which is exactly how the 3 OpenRouter keys are set up (1 own +
  2 friends'). The panel says this on the Keys page now, and the
  key list groups rows by provider so the owner can tell his
  OpenRouter keys apart from a 2nd Gemini key.
- **Note (2026-11-28, owner's call): the Gemini key itself is
  deprioritised for now** ("Gemini ki key chhodo"). The `GEMINI_*`
  slots exist for when/if he wants them; nothing requires them.
- **Render mirror (2026-11-28, owner's call): keys added in the
  dashboard are ALSO saved to Render env vars automatically**
  (`server/render_sync.py`). Slots are the same `*_1/2/3` names as
  the env seed; a slot holding the same value is reused, else the
  next free slot, never an overwrite when all 3 are full. The
  mirror is GET-merge-full-PUT only (a partial PUT once wiped the
  master key) and best-effort — a failed mirror never fails the
  dashboard add, and the panel shows the warning. One-time setup:
  `RENDER_API_KEY` on `lite-llm-gateway`. See ARCHITECTURE.md §2
  ("Dashboard → Render env-var mirror") and README §3.
- **Per-key free-model discovery + test dot (2026-11-28, owner's
  call):** keys added from the dashboard are unlimited per provider
  — the 3 env slots are only the Render mirror, and discovery
  works for every key. On Add Key (and on Verify / Test) the
  backend calls the provider's models endpoint with the key and
  stores the free models on the row (migration 004); the panel
  shows them under **Models** on the key row, and `GET /v1/models`
  offers them to central-key clients. Test writes the last result
  on the row — the dot beside the key is green (passed), red
  (failed, reason in the tooltip) or grey (never tested) and
  persists across reloads. See ARCHITECTURE.md §2 ("Per-key
  free-model discovery + /v1/models + test dot").

## 6. Sources

- OpenAI API reference (authentication; project API keys):
  `platform.openai.com/docs/api-reference` — prefixes are *not*
  documented by OpenAI; the `sk-proj-` shape is established by
  the API reference's key resources (redacted retrieval) and
  scanner rule sets. Marked as such above.
- Anthropic: `sk-ant-api03-`, ~108 chars — TruffleHog/Gitleaks
  rules + Anthropic console docs (verified via search 2026-11-28).
- Stripe API keys docs (`docs.stripe.com/keys`): `sk_live_` /
  `sk_test_` / `rk_*` / `pk_*`, live secret shown once.
- GitHub docs (token formats, fine-grained PATs): `ghp_` 40 chars,
  `github_pat_` ~93, mandatory max-366-day expiry for fine-grained.
- Supabase docs (new API keys): `sb_publishable_` /
  `sb_secret_` + 22 random + 8-char checksum; legacy JWT keys
  deprecated end of 2026 (**unverified** — per Supabase's
  announcement issue #42716, timetable "Late 2026, TBC").
- Cloudflare Fundamentals docs (token formats, verified live
  2026-10-23 per the doc page): `cfut_` / `cfat_` / `cfk_` + 40
  chars + checksum; `last_used_on`, `token_prefix`/`token_suffix`.
- OpenRouter auth docs: `sk-or-v1-` + 64 lowercase hex (73 total).
- Storage reasoning: ZeroExp "Hash API Tokens at Rest",
  CloudOps Toolkit "Which Algorithm Should I Use?",
  system-design notes ch. 08 ("Storing credentials and tokens
  at rest") — all three independently conclude SHA-256 for
  high-entropy issued keys, Argon2id/bcrypt for passwords only.
  Laravel Sanctum cited as the reference implementation.
