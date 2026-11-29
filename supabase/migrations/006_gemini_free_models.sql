-- Align Gemini defaults and local accounting with Google's current free chat catalog.
-- Run after 005_guests.sql. Existing project/model usage remains in history.
update public.providers
set default_model = 'gemini-3.8-flash',
    daily_limit = null,
    reset_clock = null
where id = 'gemini';

-- Google applies Gemini daily quotas by project and model; a fixed per-key
-- limit such as 20/day was misleading and could block a still-available model.
-- The gateway applies conservative model-specific RPM guardrails in process.
--
update public.provider_keys
set daily_limit = null
where provider = 'gemini';

update public.combos
set steps = (
  select jsonb_agg(
    case when entry.value = to_jsonb('gemini/gemini-2.5-flash'::text)
      then to_jsonb('gemini/gemini-3.8-flash'::text)
      else entry.value
    end order by entry.ordinality
  )
  from jsonb_array_elements(public.combos.steps)
       with ordinality as entry(value, ordinality)
)
where name = 'chat'
  and steps @> '["gemini/gemini-2.5-flash"]'::jsonb;
