// lite-llm admin panel — deploy-time configuration.
//
// Set API_BASE_URL to the public URL of the deployed gateway
// (the lite-llm-gateway Render web service). At build time Render
// injects VITE_API_URL; if it is empty, the panel calls the same
// origin (useful when the panel is served behind the same host).
// Supabase Auth needs the project URL + anon key for login only —
// the anon key is public by design; it can ONLY authenticate, it
// cannot read the key tables (RLS denies anon/authenticated there).
window.GATEWAY_ADMIN_CONFIG = {
  apiBaseUrl: "", // e.g. "https://lite-llm-gateway.onrender.com" — set at deploy
  supabaseUrl: "", // e.g. "https://your-project-ref.supabase.co"
  supabaseAnonKey: "", // public anon key — Auth only, never for key tables
};
