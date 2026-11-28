-- lite-llm — Supabase migration 002: provider registry, admins, key metadata
--
-- Run AFTER 001_gateway.sql, in the Supabase SQL editor. Idempotent:
-- safe to re-run (IF NOT EXISTS / ON CONFLICT DO NOTHING throughout).
--
-- What this adds and why:
-- * providers — the runtime registry (9Router's registry files as a
--   table): base URL, auth style, validation endpoint, default
--   model, daily limit, reset clock. Adding a provider = one row
--   here + one entry in server/providers.py; the router never
--   hardcodes a provider.
-- * admins — the allow-list for the admin panel. Supabase Auth owns
--   the password; this table says WHICH auth user is the admin.
--   The backend verifies the JWT with GoTrue, then checks this
--   table. Empty table = nobody is admin (deliberately — there is
--   no default admin and no default password).
-- * provider_keys.meta / .model / .litellm_deployment — the router
--   needs to know, per key, which upstream model it serves and
--   which deployment name identifies it (shown in /v1/models).
--   Custom providers keep their base URL + display name in meta.
--
-- RLS: ON for every new table, NO policies for anon/authenticated
-- (same rule as 001). Only the service-role key — server-side only
-- — can read/write.

-- ---------------------------------------------------------------------------
-- providers: runtime registry (seeded with the five known providers)
-- ---------------------------------------------------------------------------
create table if not exists public.providers (
  id text primary key,                        -- slug: openrouter, nvidia_nim, ...
  display_name text not null,
  base_url text,                              -- null for custom (per-key)
  auth_header text not null default 'bearer'
    check (auth_header in ('bearer', 'x-goog-api-key')),
  validate_path text,                         -- e.g. '/models', '/key'; null = per-key
  timeout_ms int not null default 15000,
  default_model text,                         -- model a key serves unless overridden
  litellm_prefix text not null default '',    -- e.g. 'openrouter/', 'nvidia_nim/'
  daily_limit int,                            -- free requests/day; null = no daily cap
  reset_clock text                            -- 'utc-midnight' | 'pacific-midnight' | null
    check (reset_clock in ('utc-midnight', 'pacific-midnight')),
  category text not null default 'freeTier'
    check (category in ('freeTier', 'paid', 'custom')),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

insert into public.providers
  (id, display_name, base_url, auth_header, validate_path, default_model,
   litellm_prefix, daily_limit, reset_clock, category)
values
  ('openrouter', 'OpenRouter', 'https://openrouter.ai/api/v1', 'bearer', '/key',
   'nvidia/nemotron-3-ultra-550b-a55b:free', 'openrouter/', 50, 'utc-midnight', 'freeTier'),
  ('nvidia_nim', 'NVIDIA NIM', 'https://integrate.api.nvidia.com/v1', 'bearer', '/models',
   'meta/llama-3.2-90b-vision-instruct', 'nvidia_nim/', null, null, 'freeTier'),
  ('gemini', 'Google Gemini', 'https://generativelanguage.googleapis.com/v1beta', 'x-goog-api-key', '/models',
   'gemini-2.5-flash', 'gemini/', 20, 'pacific-midnight', 'freeTier'),
  ('xai', 'Grok (xAI)', 'https://api.x.ai/v1', 'bearer', '/models',
   'grok-4.3', 'xai/', null, null, 'paid'),
  ('custom', 'Custom provider', null, 'bearer', '/models',
   null, 'openai/', null, null, 'custom')
on conflict (id) do nothing;

-- ---------------------------------------------------------------------------
-- admins: which Supabase Auth users may use the admin panel
-- ---------------------------------------------------------------------------
create table if not exists public.admins (
  user_id uuid primary key,                   -- auth.users.id
  email text not null unique,
  created_at timestamptz not null default now()
);

-- Setup (run once, after creating the admin user in the dashboard):
--   insert into public.admins (user_id, email)
--   select id, email from auth.users where email = '<admin-email>';
-- Until at least one row exists, every /api/admin/* call gets 403.

-- ---------------------------------------------------------------------------
-- provider_keys: metadata the router needs per key
-- ---------------------------------------------------------------------------
alter table public.provider_keys
  add column if not exists meta jsonb not null default '{}'::jsonb;
alter table public.provider_keys
  add column if not exists model text;
alter table public.provider_keys
  add column if not exists litellm_deployment text;

-- One deployment name per key; env-seeded keys use or-1/or-2/or-3/
-- nvidia/gemini, admin-added keys use <provider>-<8 hex>.
create unique index if not exists provider_keys_deployment_idx
  on public.provider_keys (litellm_deployment)
  where litellm_deployment is not null;

-- ---------------------------------------------------------------------------
-- Row Level Security: ON, no policies (service-role only, as in 001)
-- ---------------------------------------------------------------------------
alter table public.providers enable row level security;
alter table public.admins    enable row level security;

-- Verification queries (run after applying):
--   select id, daily_limit, reset_clock from public.providers;  -- 5 rows
--   select count(*) from public.admins;                        -- 0 until setup
--   select count(*) from pg_policies where schemaname = 'public';  -- still 0
