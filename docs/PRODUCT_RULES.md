# Gateway product rules

These rules govern future changes to the admin panel and gateway.

1. Keep the frontend plain HTML, CSS and vanilla JavaScript. Use the warm paper,
   pine and brass palette; prioritize readable operational data over gradients,
   decorative cards and filler copy.
2. Distinguish a provider's **listed** model from one that has produced a real,
   non-empty chat response on a specific key. Show working, failed and untested
   separately. Keep Gemini and OpenRouter discovered extras response-probe gated.
   When the owner asks to test NVIDIA NIM candidates from a client, expose only
   the curated, freshly discovered free-chat candidates as selectable but
   unverified IDs; never label them working until a real non-empty response
   succeeds. A probe must never store prompt/response text.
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

9. Treat provider model listings as candidates, not free-tier catalogs. For Gemini, expose only documented free chat models and require a real successful response before central-key availability. Show project/model-managed quotas as dynamic; do not present a fixed per-key daily cap.
10. Gemini model discovery is not a free-tier catalog. Keep only documented free chat IDs, use a current free default, show Google's project/model-managed daily quota as dynamic, and apply conservative per-model RPM guardrails shared across each workspace's Gemini keys. Google remains authoritative and can return 429; respect cooldown and fallback.

11. For OpenRouter, a `:free` suffix or models-endpoint listing is not proof that a model works. Only expose free model IDs after a real non-empty response probe succeeds, and block unverified/failed IDs at the router even if a client guesses the name. Probe a small batch on key add; let the owner request the next batch to avoid spending quota on hundreds of candidates.


## Release and model-availability checklist

Before calling a change live, verify the merged commit is the service's latest
successful Render deployment and check the public gateway health endpoint. A
GitHub merge alone is not proof that production deployed successfully.

Before telling a user that a provider model will appear in a client picker:

- Confirm that the user's own workspace has an active upstream provider key.
  A central key authenticates the client to this gateway; it is not an NVIDIA,
  OpenRouter or Gemini provider key.
- Run key validation and model discovery. Require a successful non-empty
  response probe before calling a model working. For NVIDIA NIM, owner-requested
  candidates may appear as selectable unverified IDs after discovery so the
  owner can test them from a client.
- Confirm that the admin Central Key model list and the authenticated
  `GET /v1/models` response include the exact requestable ID. NVIDIA NIM IDs
  use the `nvidia_nim/<upstream-model-id>` prefix; OpenRouter-hosted NVIDIA
  models use `openrouter/<upstream-model-id>` and are a separate route.
- If a client does not show models, check its `/v1/models` fetch and request
  counter before changing provider logic; then refresh the client's model list.
- Rebase backend edits against current `main` and inspect the full diff so a
  fix for one provider cannot undo another provider's model filters or quota
  guardrails.
- Never ask users to paste provider or central API keys into chat, and never
  include secrets in logs, reports or model-test output.
