-- 004_gateway.sql — per-key free-model discovery + test timestamp.
-- Run AFTER 003_gateway.sql in the Supabase SQL Editor.
--
-- Adds the columns the 2026-11-28 dashboard build writes:
--   * discovered_models / models_verified_at / models_status /
--     models_error — the free models the gateway found for a key
--     by calling the provider's models endpoint WITH that key
--     (OpenRouter /models filtered to ":free", NVIDIA /v1/models,
--     Gemini /v1beta/models?key=). Written on Add Key, on Verify,
--     and on Test; a failed check never blocks the add.
--   * last_tested_at — when the key was last tested (drives the
--     green/red test-status dot in the panel; test_status itself
--     already exists since 001).
--
-- IMPORTANT: the gateway tolerates this migration NOT having run
-- yet — discovery and test results are best-effort and the add
-- still succeeds (the response says the columns are missing).
-- But until 004 runs, discovered models and test timestamps are
-- NOT persisted across restarts: run this file to make them stick.
--
-- Verify after running:
--   select column_name from information_schema.columns
--   where table_schema = 'public' and table_name = 'provider_keys'
--   and column_name in ('discovered_models', 'models_verified_at',
--     'models_status', 'models_error', 'last_tested_at');
-- (expect 5 rows)
alter table public.provider_keys
  add column if not exists discovered_models jsonb not null default '[]'::jsonb,
  add column if not exists models_verified_at timestamptz,
  add column if not exists models_status text not null default 'unverified'
    check (models_status in ('unverified', 'verified', 'failed')),
  add column if not exists models_error text,
  add column if not exists last_tested_at timestamptz;

-- RLS is already on for provider_keys (001); the new columns are
-- covered by the existing policies — no new policies needed.
