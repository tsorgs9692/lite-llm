-- lite-llm — Supabase migration 003: dashboard-generated central keys
--
-- Run AFTER 002_gateway.sql, in the Supabase SQL editor. Idempotent:
-- safe to re-run (IF NOT EXISTS / ON CONFLICT DO NOTHING throughout).
--
-- What this adds and why:
-- * central_keys — API keys the owner creates from the admin panel
--   ("Create Central API Key"), so the central key no longer has to
--   be copied out of Render's Environment page. The gateway accepts
--   a Bearer token that matches EITHER the LITELLM_MASTER_KEY env
--   value (unchanged — the break-glass key) OR an active row here.
--   Until this migration is run, the generate endpoint returns a
--   clear 503 telling the owner to run this file; the master key
--   keeps working throughout.
--
-- Design (see docs/api-keys-design.md for the provider research):
-- * Format: `sk-gw-` + 42 base64url chars (48 total, ~252 bits
--   from secrets.token_urlsafe(31)). Prefix convention copied from
--   Stripe/OpenAI/Anthropic/GitHub; no checksum (like OpenAI/
--   Anthropic/Stripe — checksums serve leak-detection fleets).
-- * Storage: SHA-256 hex of the full key, UNIQUE (lookup by hash).
--   Plain SHA-256 is the correct choice for high-entropy issued
--   keys — bcrypt/Argon2 are for low-entropy passwords, and a slow
--   hash on every API request would be a self-inflicted DoS (and
--   bcrypt's random salt makes indexed lookup impossible). The
--   full key is NEVER stored, logged, or returned after creation.
--   Only key_last4 is ever displayed.
-- * expires_at is enforced at auth (null = never expires) but the
--   v1 panel never sets it — schema-ready for a future expiry
--   picker. use_count rides on the best-effort last_used_at touch
--   (one UPDATE, no extra round-trip).
-- * Revocation is a timestamp, not a delete: revoked keys fail
--   closed on the next request (the gateway keeps no auth cache,
--   so revocation is instant).
--
-- RLS: ON, no policies (service-role only, same rule as 001/002).
-- The panel's Database browser deliberately does NOT list this
-- table: it renders every column except encrypted_key, and
-- displaying key_hash values would be bad hygiene. The table is
-- fully managed through API Keys (list / create / revoke).

-- ---------------------------------------------------------------------------
-- central_keys: dashboard-generated central API keys
-- ---------------------------------------------------------------------------
create table if not exists public.central_keys (
  id uuid primary key default gen_random_uuid(),
  name text not null,                        -- e.g. 'AntiGravity', 'Phone'
  key_hash text not null unique,             -- SHA-256 hex of the full key
  key_last4 text not null,                   -- last 4 chars, display only
  created_at timestamptz not null default now(),
  last_used_at timestamptz,                  -- null = never used
  use_count int not null default 0,          -- successful authentications
  expires_at timestamptz,                    -- null = never expires
  revoked_at timestamptz,                    -- null = active
  created_by uuid                            -- Supabase Auth user id (admin)
);
-- The auth lookup is `where key_hash = $1 and revoked_at is null`:
-- the UNIQUE index on key_hash serves it (one row at most).
-- Expiry is checked in the gateway after the fetch (PostgREST
-- cannot express the OR in one filter).

-- ---------------------------------------------------------------------------
-- Row Level Security: ON, no policies (service-role only, as in 001/002)
-- ---------------------------------------------------------------------------
alter table public.central_keys enable row level security;

-- Verification queries (run after applying):
--   select count(*) from public.central_keys;           -- 0 until created
--   select tablename, rowsecurity from pg_tables
--     where schemaname = 'public' and tablename = 'central_keys';
--   select count(*) from pg_policies
--     where schemaname = 'public' and tablename = 'central_keys';  -- 0
