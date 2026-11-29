# Gateway product rules

These rules govern future changes to the admin panel and gateway.

1. Keep the frontend plain HTML, CSS and vanilla JavaScript. Use the warm paper,
   pine and brass palette; prioritize readable operational data over gradients,
   decorative cards and filler copy.
2. Distinguish a provider's **listed** model from one that has produced a real,
   non-empty chat response on a specific key. Show working, failed and untested
   separately. Advertise discovered extra models to clients only after a
   successful real response probe. A probe must never store prompt/response text.
3. Probe at most one free-tier model automatically when a key is added. Further
   probes run in small user-triggered batches. Never automatically probe paid or
   custom providers. State clearly that probes use the provider's quota.
4. Report diagnostics as upstream **attempts**, not distinct client requests.
   Keep samples and time ranges explicit. Never call an unknown price $0.
5. Make cold starts visible: after a slow gateway request, show a waking state,
   then an honest connected/error state. Prevent overlapping refresh polls.
6. Give each invited friend a separate Supabase Auth login, upstream key pool,
   central keys, routing and usage. Never let a friend access owner keys or
   global settings, and never let the owner's router consume a friend's key.
   Public self-registration stays off. The owner creates credentials and shares
   them privately; full passwords and central keys are displayed once.
7. Migration 005 must be applied before enabling personal workspaces in
   production. If its tables/columns are missing, fail closed. Keep the
   service-role key and upstream plaintext keys on the backend only.
8. Future improvements require a concrete proposal: describe user value,
   provider quota/cost impact, data isolation impact, and a verification plan
   before changing production behavior. Prefer improvements that keep the
   user's additional spend at ₹0.

## Next proposals to evaluate

- Add retention and export for request IDs, per-attempt duration and fallback
  traces introduced by migration 005; cap or archive old rows as volume grows.
- Owner-visible test freshness and an account-level quota grouping; key-level
  gateway counters do not represent the provider's entire account usage.
- A guided first-request check for a newly created personal central key.
- Guest self-service password change and reset flow, with short-lived access
  and optional key expiry.
