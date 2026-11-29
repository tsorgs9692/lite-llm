-- The add-key workflow persists a row as "checking" while provider
-- validation and free-model probes run asynchronously. Keep this state
-- valid in the same status constraint used by the gateway.
alter table public.provider_keys
  drop constraint if exists provider_keys_status_check;

alter table public.provider_keys
  add constraint provider_keys_status_check
  check (status in ('active', 'cooldown', 'disabled', 'invalid', 'checking'));
