-- Invite-only personal workspaces. Apply after 004_gateway.sql.
-- The service-role backend is the only reader/writer. An authenticated JWT
-- alone cannot see another person's keys or usage via PostgREST.
create table if not exists public.guest_accounts (
  user_id uuid primary key,
  email text not null unique,
  created_by uuid not null,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);
alter table public.guest_accounts enable row level security;

alter table public.provider_keys
  add column if not exists owner_user_id uuid;
alter table public.central_keys
  add column if not exists owner_user_id uuid;
alter table public.usage_history
  add column if not exists request_id uuid,
  add column if not exists duration_ms integer,
  add column if not exists owner_user_id uuid;
create index if not exists provider_keys_owner_idx
  on public.provider_keys (owner_user_id, provider, priority);
create index if not exists central_keys_owner_idx
  on public.central_keys (owner_user_id);
create index if not exists usage_history_request_idx
  on public.usage_history (request_id, created_at);
create index if not exists usage_history_owner_idx
  on public.usage_history (owner_user_id, created_at desc);

-- Existing rows have NULL owner_user_id and stay in the owner's pool.
-- Guest keys always carry their Supabase Auth user ID. Do not change
-- existing owner rows when applying this migration.
