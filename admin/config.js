// lite-llm admin panel — deploy-time configuration.
//
// The panel is a static site, so it cannot read server env vars.
// It self-configures instead:
//   1. apiBaseUrl below is the public gateway URL (not a secret).
//      Override it here only for a different deployment.
//   2. The Supabase project URL + anon key are fetched from the
//      gateway itself: GET {apiBaseUrl}/api/admin/config (public,
//      returns only those two public values). They are needed for
//      the GoTrue login call. Values set here win over the fetch —
//      set them for local development against another project.
//
// The anon key is public by design: it can ONLY authenticate.
// RLS denies it every gateway table; all key data flows through
// the gateway's admin API with the service-role key server-side.
window.GATEWAY_ADMIN_CONFIG = {
  apiBaseUrl: "https://lite-llm-gateway.onrender.com",
  supabaseUrl: "", // e.g. "https://your-project-ref.supabase.co"
  supabaseAnonKey: "", // public anon key — Auth only, never for key tables
};
