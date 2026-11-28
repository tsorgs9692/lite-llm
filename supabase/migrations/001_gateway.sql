-- lite-llm — Supabase migration 001: gateway tables
--
-- Run in the Supabase SQL editor (or `supabase db push`). Apply once
-- to a fresh project. No demo keys are seeded — the admin adds keys
-- from the panel (each one validated live before it is stored).
--
-- DESIGN (from the research report + 9Router reverse-engineering):
-- * Keys are stored ENCRYPTED (app-layer AES-256-GCM, key = ENCRYPTION_KEY
--   in the backend's env vars). 9Router stores secrets UNENCRYPTED in a
--   SQLite JSON blob — do NOT copy that. Supabase never sees plaintext.
-- * Rotation/cooldown state lives HERE, not in memory: Render free
--   sleeps after 15 min idle and restarts often; 9Router loses all of
--   its in-memory rotation state on restart. Ours survives.
-- * Cooldowns are PER-MODEL locks, not per-account (9Router §3.4):
--   one bad model never blocks the whole key. The model_locks table is
--   the normalized Supabase equivalent of 9Router's modelLock_<model>
--   fields in the connection JSON blob.
-- * Row Level Security: RLS is ON for every table and there are NO
--   policies for `anon` or `authenticated` — the frontend never queries
--   these tables directly. ALL key operations go through the backend
--   API with the service-role key (server-side only). A table with RLS
--   off would stream everything to any client subscriber; never enable
--   Realtime on provider_keys.
-- * No LiteLLM tables: LiteLLM was removed 2026-11-28; the gateway
--   stores nothing in Postgres directly — all state is these tables,
--   reached over PostgREST with the service-role key.

-- ---------------------------------------------------------------------------
-- provider_keys: the rotation pool. One row per upstream key, all providers.
-- Key selection is FILL-FIRST (sequential drain) by `priority` ascending:
-- the lowest-priority healthy key absorbs everything until it locks,
-- then the next. That is normal behaviour, not an error.
-- ---------------------------------------------------------------------------
create table if not exists public.provider_keys (
  id uuid primary key default gen_random_uuid(),
  provider text not null
    check (provider in ('openrouter', 'nvidia_nim', 'gemini', 'xai', 'custom')),
  label text not null,                       -- e.g. 'Own', 'Friend 1 — Aarav'
  owner_name text,                           -- who the account belongs to
  encrypted_key bytea not null,              -- AES-256-GCM ciphertext, never plaintext
  key_last4 text,                            -- last 4 chars, display only
  priority int not null default 999,         -- lower = tried first (fill-first)
  is_active boolean not null default true,
  status text not null default 'active'
    check (status in ('active', 'cooldown', 'disabled', 'invalid')),
  daily_limit int,                           -- e.g. 50 for OpenRouter free; null = unknown
  daily_used int not null default 0,         -- reset by the daily counter job (UTC day)
  cooldown_until timestamptz,               -- null = not cooling down
  backoff_level int not null default 0,      -- 429 exponential backoff level (resets on success)
  last_used_at timestamptz,
  consecutive_use_count int not null default 0,  -- round-robin stickiness (default sticky 3)
  last_error text,                           -- first 200 chars of the last error
  error_code int,                            -- last HTTP status from this key
  last_error_at timestamptz,
  test_status text not null default 'unknown'
    check (test_status in ('unknown', 'active', 'unavailable')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists provider_keys_rotation_idx
  on public.provider_keys (provider, is_active, priority);
create index if not exists provider_keys_cooldown_idx
  on public.provider_keys (cooldown_until);

-- ---------------------------------------------------------------------------
-- model_locks: per-model cooldown locks (9Router §3.4).
-- A failure locks ONE model on ONE key until locked_until; other models
-- on the same key stay usable. Durations (see docs/fallback-design.md):
--   429 / rate-limit text -> exponential backoff, 2 s base, 5 min cap
--   401/402/403/404       -> fixed 2 min
--   unmatched 5xx/timeout -> 30 s transient
--   request-scoped 4xx (400, context overflow, bad param) -> NO lock
--     (the chain still advances to the next model, but the key stays
--     healthy — cooling a healthy key on a bad request is a bug).
-- ---------------------------------------------------------------------------
create table if not exists public.model_locks (
  id uuid primary key default gen_random_uuid(),
  provider text not null,
  model text not null,
  provider_key_id uuid references public.provider_keys (id) on delete cascade,
  locked_until timestamptz not null,
  backoff_level int not null default 0,
  reason text,                               -- e.g. '429 rate limit', '401 invalid key'
  created_at timestamptz not null default now(),
  unique (provider, model, provider_key_id)
);
create index if not exists model_locks_expiry_idx
  on public.model_locks (locked_until);

-- ---------------------------------------------------------------------------
-- usage_history: one row per request (9Router usageRepo triple-write #1).
-- usage_ledger is the daily aggregate built from this table.
-- Tokens are canonicalised like 9Router: prompt_tokens INCLUDES
-- cache-read + cache-creation; cached_tokens is the cache-read subset.
-- When the provider omits usage, estimate chars/4 and flag estimated=true.
-- ---------------------------------------------------------------------------
create table if not exists public.usage_history (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  provider text not null,
  model text not null,
  provider_key_id uuid references public.provider_keys (id) on delete set null,
  endpoint text,                             -- e.g. '/v1/chat/completions'
  prompt_tokens int,
  completion_tokens int,
  cached_tokens int,
  cost_usd numeric(12, 6) default 0,         -- 0 when pricing is unknown (not a wrong number)
  status_code int,
  error_type text,                           -- daily_cap | per_minute | upstream | auth | billing | null
  estimated boolean not null default false
);
create index if not exists usage_history_created_idx
  on public.usage_history (created_at desc);
create index if not exists usage_history_key_idx
  on public.usage_history (provider_key_id, created_at desc);

-- ---------------------------------------------------------------------------
-- usage_ledger: daily aggregate, one row per (date, provider, model).
-- Triple-write #2 (9Router): per-request row + daily upsert + lifetime
-- counter. The admin panel's Quota page reads THIS table — never a
-- provider quota API, because OpenRouter/NVIDIA/Gemini expose no reset
-- countdown. Our own counter IS the quota display; OpenRouter resets
-- 00:00 UTC = 05:30 IST (computed in the panel, not polled).
-- ---------------------------------------------------------------------------
create table if not exists public.usage_ledger (
  id uuid primary key default gen_random_uuid(),
  date date not null,
  provider text not null,
  model text not null,
  provider_key_id uuid references public.provider_keys (id) on delete set null,
  requests int not null default 0,
  tokens_in int not null default 0,
  tokens_out int not null default 0,
  cached_tokens int not null default 0,
  cost_usd numeric(12, 6) not null default 0,
  updated_at timestamptz not null default now(),
  unique (date, provider, model, provider_key_id)
);
create index if not exists usage_ledger_date_idx
  on public.usage_ledger (date desc);

-- ---------------------------------------------------------------------------
-- combos: ordered fallback chains ("tiers" in 9Router's README language).
-- A combo is just a user-ordered list of provider/model strings; one
-- virtual model name = one combo. Name rule (9Router):
-- /^[a-zA-Z0-9_.\-]+$/ — a name containing '/' is never a combo.
-- Strategies: fallback (strictly sequential, ship first), round-robin
-- (rotate start index, sticky limit 3). smart/fusion are phase 2 only.
-- ---------------------------------------------------------------------------
create table if not exists public.combos (
  id uuid primary key default gen_random_uuid(),
  name text not null unique
    check (name ~ '^[A-Za-z0-9_.\-]+$'),
  steps jsonb not null default '[]'::jsonb,  -- ordered ["openrouter/<model>", "nvidia_nim/<model>", ...]
  strategy text not null default 'fallback'
    check (strategy in ('fallback', 'round-robin', 'smart', 'fusion')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
-- The default free-first chain (matches litellm_config.yaml fallbacks).
-- NOTE (2026-11-28): the NVIDIA step MUST use the provider slug
-- "nvidia_nim" (not "nvidia") — the router splits each step on the
-- first "/" and looks up keys by that slug; "nvidia/..." matched
-- no provider, so the NVIDIA leg was silently never tried.
insert into public.combos (name, steps, strategy) values
  ('chat', '["openrouter/nvidia/nemotron-3-ultra-550b-a55b:free", "nvidia_nim/meta/llama-3.2-90b-vision-instruct", "gemini/gemini-2.5-flash"]'::jsonb, 'fallback')
on conflict (name) do nothing;

-- ---------------------------------------------------------------------------
-- admin_settings: single-row-ish key/value store for gateway settings.
-- Rotation state, provider strategies and toggles live here — in
-- Supabase, not in memory (Render free restarts lose memory state).
-- ---------------------------------------------------------------------------
create table if not exists public.admin_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
insert into public.admin_settings (key, value) values
  ('fallback_strategy', '{"default": "fill-first", "sticky_round_robin_limit": 3}'::jsonb),
  ('paid_fallback_enabled', '{"grok": false}'::jsonb),
  ('central_key_daily_budget', '{"requests_per_day": 500}'::jsonb),
  ('openrouter_reset_ist', '{"time": "05:30", "note": "00:00 UTC = 05:30 IST; computed, not polled"}'::jsonb)
on conflict (key) do nothing;

-- ---------------------------------------------------------------------------
-- Row Level Security: ON for every table, NO policies for anon/authenticated.
-- With RLS on and no policy, every access is denied by default; only the
-- service-role key (which bypasses RLS) can read/write. All admin-panel
-- operations go through the backend API — never direct table access.
-- ---------------------------------------------------------------------------
alter table public.provider_keys   enable row level security;
alter table public.model_locks     enable row level security;
alter table public.usage_history   enable row level security;
alter table public.usage_ledger    enable row level security;
alter table public.combos          enable row level security;
alter table public.admin_settings  enable row level security;

-- Verification queries (run after applying):
--   select count(*) from public.provider_keys;   -- 0 (no demo keys)
--   select tablename, rowsecurity from pg_tables where schemaname = 'public';
--   select count(*) from pg_policies where schemaname = 'public';  -- 0
--   select * from public.combos;                 -- 1 row: chat
