// lite-llm admin panel — app logic (vanilla JS, no build step, no SDK).
//
// FLOW (what the owner asked for, in order):
//   1. LOGIN FIRST. The login screen is the only thing visible until
//      a Supabase Auth sign-in succeeds. Nothing else loads first.
//   2. KEYS AT A GLANCE. The first thing after login is the Overview:
//      how many keys are installed, and a per-key list (deployment,
//      provider, status, last-4, daily limit vs used), loaded live
//      from GET /api/admin/overview.
//   3. AUTOMATIC FETCH. Data loads itself right after login and
//      refreshes every 10 s (skipped while the tab is hidden). No manual
//      refresh button is the primary path. A loading state shows while
//      fetching; an error banner shows if the backend is unreachable.
//      PER-CLICK SPEED: each section shows its CACHED data instantly
//      on click (stale-while-revalidate) and refreshes in the
//      background — "refreshing…" in the topbar while it does. The
//      first request after 15 min idle still takes ~30-60 s: the
//      gateway sleeps on Render free, and no frontend trick can fix
//      that. Once warm, clicks are instant.
//   4. ADD KEY. A dedicated form (Keys page) adds an upstream key
//      through POST /api/admin/keys. After it saves, the key appears
//      in the list and the count automatically on the next refresh.
//      A full key value is NEVER displayed back — only last-4.
//      One provider can have several keys (each its own row, tried
//      in priority order). Central API keys are created in the same
//      section (POST /api/admin/central-keys) — the full value is
//      shown EXACTLY ONCE, in a warning box, and never again.
//
// Auth: Supabase Auth via the GoTrue REST API directly (no JS SDK).
//   POST {supabaseUrl}/auth/v1/token?grant_type=password
// The session (access + refresh token) lives in sessionStorage:
// a refresh keeps the user signed in, closing the tab signs out.
// It is never localStorage (which would persist across sessions).
// The access token is sent as Authorization: Bearer on every
// /api/admin/* call; a 401 refreshes it once via the refresh
// token, then falls back to the login screen. The backend verifies
// the JWT and checks the `admins` table — a valid login that is
// not the admin gets 403.
// Supabase URL + anon key come from GET {gateway}/api/admin/config
// (public, anon key only) unless set in config.js.
// Keys are NEVER fetched to this page: the backend returns only
// last-4 + counters. Keys are sent to the backend only on add,
// over TLS, and are encrypted server-side before storage.

(function () {
  "use strict";
  var cfg = window.GATEWAY_ADMIN_CONFIG || {};
  var API = (cfg.apiBaseUrl || "").replace(/\/$/, "") || "";
  var guestMode = false;
  var ownerCentralIntro = document.getElementById("central-intro").textContent;
  var SB_URL = (cfg.supabaseUrl || "").replace(/\/$/, "");
  var SB_ANON = cfg.supabaseAnonKey || "";
  var token = null; // access token (also persisted, see SESSION_KEY)
  var refreshToken = null;
  var tokenExpiresAt = 0; // epoch ms
  var refreshingToken = null; // in-flight refresh promise, shared
  // Session: the Supabase JWT pair lives in sessionStorage — a
  // refresh keeps the user signed in, closing the tab signs out.
  // Never localStorage (that would persist across sessions).
  var SESSION_KEY = "lite-llm-admin-session";
  function saveSession() {
    try {
      if (token) {
        sessionStorage.setItem(SESSION_KEY, JSON.stringify({
          access_token: token, refresh_token: refreshToken,
          expires_at: tokenExpiresAt, email: email,
        }));
      } else {
        sessionStorage.removeItem(SESSION_KEY);
      }
    } catch (err) { /* private mode: stay in-memory only */ }
  }
  function loadSession() {
    try {
      var raw = sessionStorage.getItem(SESSION_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (err) { return null; }
  }
  var email = "";
  var pollTimer = null;
  var countdownTimer = null;
  var dbCache = null; // last GET /api/admin/database payload
  var diagnosticsCacheAt = 0;
  var loadingAll = false;
  var settingsCache = {};
  // Stale-while-revalidate: each section's last payload, rendered
  // instantly on click while fresh data loads in the background.
  var sectionCache = { providers: null, usage: null, settings: null };
  var centralKeysCache = null;
  var renderSyncEnabled = false;
  // Test-status dot + per-key models (migration 004): which key
  // rows are expanded (survives the 10 s loadAll() re-render —
  // the detail row is re-added from the fresh data), which keys
  // have a Verify call in flight, and the last keys payload for
  // the delegated row actions.
  var expandedKeys = {};
  var verifyingKeys = {};
  var keysCache = [];
  var centralModelsCache = null;
  var refreshing = 0; // outstanding background refreshes
  function setRefreshing(on) {
    refreshing += on ? 1 : -1;
    if (refreshing < 0) refreshing = 0;
    var el = $("refresh-note");
    if (el) el.textContent = refreshing > 0 ? "refreshing…" : "";
  }

  var ROUTES = {
    overview: "Overview",
    keys: "API Keys",
    providers: "Providers & Fallback",
    usage: "Usage",
    database: "Database",
    settings: "Settings",
    central: "Central Key",
  };

  function $(id) { return document.getElementById(id); }
  function show(el, on) { if (el) el.classList.toggle("hidden", !on); }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function banner(msg, kind) {
    var b = $("banner");
    if (!msg) { b.classList.add("hidden"); b.textContent = ""; return; }
    b.className = kind === "info" ? "info" : "error";
    b.textContent = msg;
  }

  function setPill(el, text, kind) {
    el.textContent = text;
    el.className = "pill " + kind;
  }

  // Exchange the stored refresh token for a fresh access token
  // (GoTrue rotates the refresh token — save the new pair).
  // Returns true on success. Concurrent callers share one request.
  async function refreshAccessToken() {
    if (!refreshToken) return false;
    if (refreshingToken) return refreshingToken;
    refreshingToken = (async function () {
      try {
        var res = await fetch(SB_URL + "/auth/v1/token?grant_type=refresh_token", {
          method: "POST",
          headers: { "apikey": SB_ANON, "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok || !data.access_token) return false;
        token = data.access_token;
        if (data.refresh_token) refreshToken = data.refresh_token;
        tokenExpiresAt = Date.now() + ((data.expires_in || 3600) * 1000);
        saveSession();
        return true;
      } catch (err) { return false; }
    })();
    try { return await refreshingToken; } finally { refreshingToken = null; }
  }

  async function api(path, opts, _retried) {
    if (guestMode && path.indexOf("/api/admin/") === 0) {
      path = path.replace("/api/admin/", "/api/guest/");
    }
    opts = opts || {};
    opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (token) opts.headers["Authorization"] = "Bearer " + token;
    var res = await fetch(API + path, opts);
    if (res.status === 401 && token && !_retried) {
      // Token expired mid-session: refresh once and retry; if the
      // refresh fails the session is dead — back to the login screen.
      if (await refreshAccessToken()) return api(path, opts, true);
      signOut();
      throw new Error("session expired — please sign in again");
    }
    var body = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      var error = new Error((body.error && body.error.message) || ("HTTP " + res.status));
      error.status = res.status;
      throw error;
    }
    return body;
  }

  // --- self-config: fetch the public Supabase values from the gateway.
  async function loadPublicConfig() {
    if (SB_URL && SB_ANON) return true;
    if (!API) return false;
    try {
      var res = await fetch(API + "/api/admin/config");
      if (!res.ok) return false;
      var data = await res.json();
      if (data.supabase_url) SB_URL = data.supabase_url;
      if (data.supabase_anon_key) SB_ANON = data.supabase_anon_key;
      return !!(SB_URL && SB_ANON);
    } catch (err) { return false; }
  }

  // --- routing (hash): #/overview (default), #/keys, ... ---
  function currentRoute() {
    var r = (location.hash || "#/overview").replace(/^#\/?/, "");
    return ROUTES[r] ? r : "overview";
  }

  function showRoute(route) {
    if (guestMode && ["providers", "database", "settings"].indexOf(route) !== -1) {
      location.hash = "#/overview";
      return;
    }
    document.querySelectorAll("#nav .nav-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-route") === route);
    });
    document.querySelectorAll("#views [data-view]").forEach(function (s) {
      show(s, s.getAttribute("data-view") === route);
    });
    $("page-title").textContent = ROUTES[route];
    if (route === "usage") loadUsage();
    if (route === "database") loadDatabase();
    if (route === "settings") { loadSettings(); loadGuests(); }
    if (route === "providers") loadProviders();
    if (route === "keys") loadCentralKeys();
    if (route === "central") renderCentral();
  }

  window.addEventListener("hashchange", function () { showRoute(currentRoute()); });

  document.querySelectorAll("#nav .nav-btn").forEach(function (b) {
    b.addEventListener("click", function () {
      location.hash = "#/" + b.getAttribute("data-route");
    });
  });

  // --- theme toggle (OS default; override stored locally) ---
  var savedTheme = null;
  try { savedTheme = localStorage.getItem("lite-llm-theme"); } catch (err) { /* private mode */ }
  if (savedTheme === "dark" || savedTheme === "light") {
    document.documentElement.setAttribute("data-theme", savedTheme);
  }
  $("theme-btn").addEventListener("click", function () {
    var cur = document.documentElement.getAttribute("data-theme") ||
      (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    var next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("lite-llm-theme", next); } catch (err) { /* ignore */ }
  });

  // --- login (GoTrue REST, no SDK) ---
  var passwordToggle = document.querySelector(".login-password-toggle");
  passwordToggle.addEventListener("click", function () {
    var password = $("login-password");
    var showPassword = password.type === "password";
    password.type = showPassword ? "text" : "password";
    passwordToggle.textContent = showPassword ? "Hide" : "Show";
    passwordToggle.setAttribute("aria-label", showPassword ? "Hide password" : "Show password");
    passwordToggle.setAttribute("aria-pressed", String(showPassword));
  });

  $("login-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("login-error").textContent = "";
    $("login-status").textContent = "Signing in…";
    $("login-status").classList.add("busy");
    var wakeTimer = setTimeout(function () {
      $("login-status").textContent = "Waking gateway… Free service may take about a minute after idle time.";
    }, 3500);
    var btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Signing in…";
    try {
      var ok = await loadPublicConfig();
      if (!ok) throw new Error("could not reach the gateway for sign-in config — is it awake? (Render free sleeps after 15 min idle; retry in ~30 s)");
      var em = $("login-email").value.trim();
      var pw = $("login-password").value;
      var res = await fetch(SB_URL + "/auth/v1/token?grant_type=password", {
        method: "POST",
        headers: { "apikey": SB_ANON, "Content-Type": "application/json" },
        body: JSON.stringify({ email: em, password: pw }),
      });
      var data = await res.json();
      if (!res.ok) throw new Error(data.error_description || data.msg || ("HTTP " + res.status));
      token = data.access_token;
      refreshToken = data.refresh_token || null;
      tokenExpiresAt = Date.now() + ((data.expires_in || 3600) * 1000);
      email = em;
      $("login-password").value = "";
      $("login-password").type = "password";
      passwordToggle.textContent = "Show";
      passwordToggle.setAttribute("aria-label", "Show password");
      passwordToggle.setAttribute("aria-pressed", "false");
      saveSession();
      $("login-status").textContent = "Signed in.";
      enterApp();
    } catch (err) {
      $("login-error").textContent = "Sign-in failed: " + err.message;
    } finally {
      clearTimeout(wakeTimer);
      $("login-status").classList.remove("busy");
      btn.disabled = false;
      btn.textContent = "Sign in";
    }
  });

  // --- entering / leaving the app (shared by login + session restore) ---
  function enterApp() {
    $("admin-email").textContent = "Signed in as " + email;
    show($("view-login"), false);
    show($("sidebar"), true);
    show($("topbar"), true);
    show($("views"), true);
    if (location.hash !== "#/overview") location.hash = "#/overview";
    showRoute("overview");
    loadAll(); // auto-fetch immediately after login
    if (pollTimer) clearInterval(pollTimer);
    if (countdownTimer) clearInterval(countdownTimer);
    pollTimer = setInterval(loadAll, 30000); // refresh every 30 s; focus/return refreshes immediately
    countdownTimer = setInterval(updateResetCountdown, 1000);
    updateResetCountdown();
  }

  function enterGuestMode() {
    guestMode = true;
    ["providers", "database", "settings"].forEach(function (route) {
      var nav = document.querySelector('#nav [data-route="' + route + '"]');
      if (nav) nav.classList.add("hidden");
    });
    $("custom-provider-section").classList.add("hidden");
    $("render-sync-note").classList.add("hidden");
    document.querySelectorAll(".owner-only").forEach(function (el) { el.classList.add("hidden"); });
    document.querySelectorAll('#add-provider option[value="xai"], #add-provider option[value="custom"]')
      .forEach(function (el) { el.disabled = true; });
    $("page-title").textContent = "My workspace";
    $("central-intro").textContent = "Create a personal central key for your app. It can use only your own upstream keys.";
  }

  function signOut() {
    token = null;
    refreshToken = null;
    tokenExpiresAt = 0;
    guestMode = false;
    ["providers", "database", "settings"].forEach(function (route) {
      var nav = document.querySelector('#nav [data-route="' + route + '"]');
      if (nav) nav.classList.remove("hidden");
    });
    $("custom-provider-section").classList.remove("hidden");
    $("render-sync-note").classList.remove("hidden");
    $("central-intro").textContent = ownerCentralIntro;
    $("guest-once-password").textContent = "";
    $("guest-once-email").textContent = "";
    show($("guest-once"), false);
    $("central-once-key").textContent = "";
    show($("central-once"), false);
    dbCache = null;
    centralModelsCache = null;
    sectionCache = { providers: null, usage: null, settings: null };
    centralKeysCache = null;
    keysCache = [];
    diagnosticsCacheAt = 0;
    expandedKeys = {};
    verifyingKeys = {};
    ["ov-keys-body", "keys-body", "ov-recent", "usage-recent", "usage-by-provider",
     "usage-by-model", "central-keys-body", "settings-table", "locks-body", "guests-body"]
      .forEach(function (id) { $(id).innerHTML = ""; });
    ["db-detail-body", "db-tables"].forEach(function (id) { $(id).innerHTML = ""; });
    show($("db-detail"), false);
    $("login-status").textContent = "";
    ["quota-list", "providers-grid", "diag-errors", "diag-traces", "central-models-list"]
      .forEach(function (id) { $(id).textContent = ""; });
    ["ov-keys", "ov-requests", "ov-provider", "ov-fallbacks", "us-requests",
     "us-tokens-in", "us-tokens-out", "us-cost", "diag-success", "diag-failed"]
      .forEach(function (id) { $(id).textContent = "–"; });
    document.querySelectorAll(".owner-only").forEach(function (el) { el.classList.remove("hidden"); });
    document.querySelectorAll('#add-provider option[value="xai"], #add-provider option[value="custom"]')
      .forEach(function (el) { el.disabled = false; });
    saveSession();
    if (pollTimer) clearInterval(pollTimer);
    if (countdownTimer) clearInterval(countdownTimer);
    pollTimer = countdownTimer = null;
    show($("views"), false);
    show($("topbar"), false);
    show($("sidebar"), false);
    show($("view-login"), true);
    $("login-password").value = "";
    $("login-password").type = "password";
    passwordToggle.textContent = "Show";
    passwordToggle.setAttribute("aria-label", "Show password");
    passwordToggle.setAttribute("aria-pressed", "false");
    banner("");
  }

  $("signout-btn").addEventListener("click", function () { signOut(); });

  // --- auto-fetch: overview + health on every poll ---
  // Parallel (was: health, then overview, sequential) and skipped
  // while the tab is hidden — a background tab needs no fresh data.
  async function loadAll() {
    if (document.hidden || loadingAll) return;
    loadingAll = true;
    setPill($("pill-gateway"), "gateway: connecting…", "mut");
    var wakeTimer = setTimeout(function () {
      setPill($("pill-gateway"), "gateway: waking…", "warn");
      banner("Waking gateway… Render Free can take about a minute after 15 minutes idle.", "info");
    }, 3500);
    try {
      var results;
      try {
        results = await Promise.all([
          api("/api/admin/health"), api("/api/admin/overview"),
        ]);
      } catch (err) {
        if (err.status !== 403 || guestMode) throw err;
        enterGuestMode();
        results = await Promise.all([
          api("/api/admin/health"), api("/api/admin/overview"),
        ]);
      }
      var health = results[0];
      setPill($("pill-gateway"), "gateway: ok", "ok");
      setPill($("pill-supabase"), "supabase: " + (health.supabase ? "connected" : "down"),
              health.supabase ? "ok" : "bad");
      renderSyncNote(health.render_sync);
      banner("");
      renderOverview(results[1]);
      if (Date.now() - diagnosticsCacheAt > 60000) {
        diagnosticsCacheAt = Date.now();
        api("/api/admin/diagnostics").then(renderDiagnostics).catch(function () {
          diagnosticsCacheAt = 0;
        });
      }
    } catch (err) {
      setPill($("pill-gateway"), "gateway: unreachable", "bad");
      setPill($("pill-supabase"), "supabase: unknown", "mut");
      banner("Backend unreachable: " + err.message +
        " — the gateway sleeps after 15 min idle on Render free; wait ~30 s and it recovers on its own.", "error");
    } finally {
      clearTimeout(wakeTimer);
      loadingAll = false;
    }
  }

  // Keep the overview fresh when the owner returns to the tab, without
  // polling the free gateway every few seconds in the background.
  var lastReturnRefreshAt = 0;
  function refreshOnReturn() {
    if (!token || document.hidden || Date.now() - lastReturnRefreshAt < 3000) return;
    lastReturnRefreshAt = Date.now();
    loadAll();
  }
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) refreshOnReturn();
  });
  window.addEventListener("focus", refreshOnReturn);

  // --- Render env-var mirror status (server/render_sync.py) ---
  // The panel's Keys section carries a persistent note: on when the
  // backend mirrors dashboard-added keys into Render env vars, off
  // when RENDER_API_KEY is not set on the gateway (keys still work
  // immediately from Supabase — only the mirror is missing).
  function renderSyncNote(status) {
    var el = $("render-sync-note");
    if (!el) return;
    renderSyncEnabled = !!(status && status.enabled);
    if (guestMode) { el.textContent = ""; return; }
    if (renderSyncEnabled) {
      el.textContent = "Keys are stored encrypted in Supabase and work immediately. " +
        "Render environment sync is optional: use Sync to Render only when you need " +
        "a provider key mirrored there; changing Render env vars can trigger a redeploy.";
    } else {
      el.textContent = "Keys are stored encrypted in Supabase and work immediately. " +
        "Render environment sync is optional and currently unavailable; the gateway " +
        "does not need a redeploy when you add a key.";
    }
  }

  // One-line rendering of a render_sync result object (the field
  // POST /api/admin/keys and DELETE /api/admin/keys/{id} return).
  // Returns [bannerText, bannerClass]: "info" for ok/disabled, and
  // "error" for failed/slots_full so a broken mirror is unmissable.
  function renderSyncBanner(sync) {
    if (!sync) return ["", "info"];
    if (sync.status === "ok") return [sync.message || "", "info"];
    if (sync.status === "disabled" || sync.status === "skipped" ||
        sync.status === "not_found" || sync.status === "manual") return [sync.message || "", "info"];
    return [sync.message || "Render sync failed.", "error"];
  }

  // --- Test-status dot + per-key free models (migration 004) ---
  // The dot reflects the LAST test, stored on the key row
  // (test_status + last_tested_at), so it survives reloads:
  // green = last test passed, red = last test failed (reason in
  // the tooltip), grey = never tested. The panel never guesses —
  // it renders exactly what the backend stored.
  function testDot(k) {
    var cls = "dot-none", title = "Never tested — click Test";
    if (k.test_status === "active") {
      cls = "dot-ok";
      title = "Last test passed" + (k.last_tested_at ? " (" + k.last_tested_at + ")" : "");
    } else if (k.test_status === "unavailable") {
      cls = "dot-bad";
      title = "Last test failed: " + (k.last_error || "unknown reason");
    }
    return '<span class="dot ' + cls + '" title="' + esc(title) + '"></span>';
  }

  function modelProbeFresh(probe) {
    if (!probe || probe.status !== "working") return false;
    if (!probe.checked_at) return true;
    var checkedAt = Date.parse(probe.checked_at);
    return Number.isFinite(checkedAt) && Date.now() - checkedAt >= 0 &&
      Date.now() - checkedAt <= 86400000;
  }

  // One line summarising a discovery result for the Add-key banner.
  function discoveryMsg(disc) {
    if (!disc) return "";
    if (disc.status === "verified") {
      var n = (disc.models || []).length;
      var s = " Listed " + n + " candidate model" + (n === 1 ? "" : "s") + ". A listing does not prove a chat response.";
      return disc.saved === false && disc.save_error ? s + " " + disc.save_error : s;
    }
    var s2 = " Model check failed: " + (disc.error || "unknown reason") + ".";
    return disc.save_error ? s2 + " " + disc.save_error : s2;
  }

  // The expandable detail row under a key: its verified free
  // models as chips, or the failure reason, plus a Verify button
  // that re-runs the check live.
  function modelDetailHtml(k) {
    var models = k.discovered_models || [];
    var probes = k.model_probes || {};
    // Only show actual successful response probes. Free-but-untested
    // candidates and failed models stay out of the usable-model list.
    var visibleModels = Object.keys(probes).filter(function (m) {
      return modelProbeFresh(probes[m]);
    });
    var staleModels = Object.keys(probes).filter(function (m) {
      return probes[m] && probes[m].status === "working" && !modelProbeFresh(probes[m]);
    });
    var rank = { working: 0, failed: 1, skipped: 2, untested: 3 };
    visibleModels.sort(function (a, b) {
      return (rank[(probes[a] || {}).status || "untested"] -
              rank[(probes[b] || {}).status || "untested"]) || a.localeCompare(b);
    });
    var status = k.models_status || "unverified";
    var scan = k.model_scan || {};
    var working = visibleModels.length;
    var head = '<b>Working free models</b> <span class="muted">' + working + " confirmed by real response check</span><br>";
    var scanNote = "";
    if (scan.status === "checking") {
      scanNote = '<span class="scan-note"><span class="scan-pulse"></span>' +
        "Checking " + esc(scan.stage || "models") +
        (scan.total ? " · " + Number(scan.completed || 0) + "/" + Number(scan.total) : "") +
        "</span><br>";
    } else if (scan.status === "partial" || scan.status === "failed") {
      scanNote = '<span class="' + (scan.status === "failed" ? "error" : "muted") + '">' +
        esc(scan.message || "Initial model check complete.") + "</span><br>";
    }
    var body;
    if (status === "verified" && visibleModels.length) {
      var shown = visibleModels.slice(0, 60);
      body = shown.map(function (m) {
        var result = probes[m] || {};
        var state = result.status || "untested";
        if (state === "working" && result.checked_at &&
            Date.now() - Date.parse(result.checked_at) > 86400000) state = "stale";
        return '<span class="chip ' + esc(state) + '" title="' + esc(state +
          (result.http_status ? " · HTTP " + result.http_status : "") +
          (result.latency_ms ? " · " + result.latency_ms + " ms" : "") +
          (result.checked_at ? " · tested " + result.checked_at : "")) + '">' +
          esc(m) + " · " + esc(state) + "</span>";
      }).join(" ") + (visibleModels.length > 60 ? ' <span class="muted">+' + (visibleModels.length - 60) + " more</span>" : "");
    } else if (status === "verified" && staleModels.length) {
      body = '<span class="muted">' + staleModels.length +
        " earlier success(es) are over 24 hours old and hidden until checked again. Use Test next 3 responses to refresh them.</span>";
    } else if (status === "verified") {
      body = '<span class="muted">No free model has passed a real response check yet.</span>';
    } else if (status === "failed") {
      body = '<span class="error">Verification failed: ' + esc(k.models_error || "unknown reason") + "</span>";
    } else {
      body = '<span class="muted">Not verified yet — click Verify to check which free models this key can use.</span>';
    }
    var when = k.models_verified_at ? ' <span class="muted">Checked ' + esc(k.models_verified_at) + ".</span>" : "";
    return '<div class="model-detail">' + head + scanNote + body + when +
      ' <button class="small" data-verify="' + esc(k.id) + '">Refresh list</button>' +
      ' <button class="small" data-probe="' + esc(k.id) + '">Test next 3 responses</button></div>';
  }

  function dailyUsageLabel(k) {
    if (k.provider === "gemini") return "Google quota varies; 10/15 RPM guardrail";
    return k.daily_limit ? (k.daily_used + "/" + k.daily_limit) : (k.daily_used + "/?");
  }

  function renderOverview(overview) {
    var keys = overview.keys || [];
    $("ov-keys").textContent = keys.length;
    $("ov-requests").textContent = overview.requests_today ?? "–";
    $("ov-provider").textContent = overview.active_provider ?? "–";
    $("ov-fallbacks").textContent = overview.fallback_events_today ?? "–";
    $("ov-keys-body").innerHTML = keys.map(function (k) {
      var used = dailyUsageLabel(k);
      return "<tr><td class=\"mono\">" + testDot(k) + esc(k.litellm_deployment || k.id) + "</td>" +
        "<td>" + esc(k.provider) + "</td>" +
        "<td>…" + esc(k.key_last4 || "") + "</td>" +
        '<td><span class="badge ' + esc(k.status) + '">' + esc(k.status) + "</span></td>" +
        "<td>" + used + "</td></tr>";
    }).join("") || '<tr><td colspan="5" class="muted">No keys yet — add one below.</td></tr>';
    renderQuota(keys);
    renderSetup(keys);
    renderCombos(overview.combos || []);
  }

  function renderSetup(keys) {
    var root = $("setup-steps");
    if (!root) return;
    keys = keys || [];
    var working = keys.reduce(function (n, k) {
      return n + Object.keys(k.model_probes || {}).filter(function (m) {
        return modelProbeFresh(k.model_probes[m]);
      }).length;
    }, 0);
    var checking = keys.some(function (k) {
      return k.model_scan && k.model_scan.status === "checking";
    });
    var centralKnown = Array.isArray(centralKeysCache);
    var hasCentral = centralKnown && centralKeysCache.some(function (k) { return k.status === "active"; });
    var done = [keys.length > 0, working > 0, hasCentral].filter(Boolean).length;
    $("setup-progress").textContent = done + " of 3 complete";
    var steps = [
      { n: "01", title: "Add your provider key", text: keys.length ? keys.length + " key(s) saved to your private workspace." : "Connect OpenRouter, NVIDIA NIM, or Gemini.", done: keys.length > 0, action: "add", label: keys.length ? "Add another" : "Add a key" },
      { n: "02", title: "Confirm a working free model", text: checking ? "A live response check is running in the background." : (working ? working + " model(s) have returned a real response." : "Only models that pass a real response check are exposed to clients."), done: working > 0, action: "models", label: checking ? "View progress" : "Review models" },
      { n: "03", title: "Create a client credential", text: hasCentral ? "An active central key is ready for your app or friend." : (centralKnown ? "Create a separate revocable key for each client." : "Use one central key in your OpenAI-compatible app."), done: hasCentral, action: "client", label: hasCentral ? "Manage keys" : "Create client key" }
    ];
    root.innerHTML = steps.map(function (step) {
      return '<article class="setup-step ' + (step.done ? "is-done" : "") + '">' +
        '<span class="setup-index">' + (step.done ? "✓" : step.n) + "</span>" +
        '<div class="setup-copy"><b>' + esc(step.title) + '</b><span>' + esc(step.text) + "</span></div>" +
        '<button class="small" data-setup-action="' + step.action + '">' + esc(step.label) + "</button></article>";
    }).join("");
  }

  $("setup-steps").addEventListener("click", function (e) {
    var btn = e.target.closest("[data-setup-action]");
    if (!btn) return;
    var action = btn.getAttribute("data-setup-action");
    if (action === "add") {
      location.hash = "#/keys";
      setTimeout(function () { $("add-key").focus(); }, 80);
    } else if (action === "models") {
      var key = keysCache.find(function (k) { return (k.discovered_models || []).length || Object.keys(k.model_probes || {}).length; }) || keysCache[0];
      if (key) expandedKeys[key.id] = true;
      location.hash = "#/keys";
      renderQuota(keysCache);
    } else {
      location.hash = "#/keys";
      setTimeout(function () { $("central-name").focus(); }, 80);
    }
  });

  // Keys grouped by provider, so several keys on one provider are
  // obvious (each its own row, tried in priority order within the
  // provider). The group header rows carry no buttons, so the
  // delegated row actions below still read provider/label from
  // children[1]/children[2] of a data row.
  function groupByProvider(keys) {
    var groups = {};
    var order = [];
    keys.forEach(function (k) {
      if (!groups[k.provider]) { groups[k.provider] = []; order.push(k.provider); }
      groups[k.provider].push(k);
    });
    return order.map(function (p) { return { provider: p, keys: groups[p] }; });
  }

  function renderQuota(keys) {
    keysCache = keys || [];
    $("quota-list").innerHTML = groupByProvider(keys).map(function (g) {
      return "<h3>" + esc(g.provider) + " — " + g.keys.length + " key" +
        (g.keys.length === 1 ? "" : "s") + "</h3>" + g.keys.map(function (k) {
        var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
        var hot = pct >= 90 ? " hot" : "";
        return '<div class="card"><b>' + esc(k.label) + '</b> <span class="muted">(' +
          esc(k.provider) + " · " + esc(k.litellm_deployment || "") + ")</span><br>" +
          (k.provider === "gemini" ? "Google project/model quota" : (k.daily_used || 0) + "/" + (k.daily_limit || "?") + " today") +
          '<div class="bar' + hot + '"><div style="width:' + pct + '%"></div></div></div>';
      }).join("");
    }).join("") || '<p class="muted">No keys yet.</p>';
    // Full keys table (Keys page) shares the same data.
    var rows = [];
    var search = ($("keys-search").value || "").trim().toLowerCase();
    var status = $("keys-status").value;
    var filtered = keys.filter(function (k) {
      var haystack = [k.provider, k.label, k.litellm_deployment, k.model, k.key_last4].join(" ").toLowerCase();
      return (!search || haystack.indexOf(search) !== -1) && (status === "all" || k.status === status);
    });
    groupByProvider(filtered).forEach(function (g) {
      rows.push('<tr><td colspan="8"><b>' + esc(g.provider) + "</b> — " + g.keys.length +
        " key" + (g.keys.length === 1 ? "" : "s") + "</td></tr>");
      g.keys.forEach(function (k) {
        var used = k.daily_limit ? (k.daily_used + "/" + k.daily_limit) : (k.daily_used + "/?");
        var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
        var nModels = (k.discovered_models || []).length;
        var scan = k.model_scan || {};
        var modelsLabel = expandedKeys[k.id] ? "Hide models" :
          "Models" + (scan.status === "checking" ? " · checking" :
            (k.models_status === "verified" ? " (" + nModels + ")" : ""));
        rows.push("<tr><td class=\"mono\">" + esc(k.litellm_deployment || k.id) + "</td>" +
          "<td>" + esc(k.provider) + "</td><td>" + testDot(k) + esc(k.label) + "</td>" +
          "<td>…" + esc(k.key_last4 || "") + "</td>" +
          '<td><span class="badge ' + esc(k.status) + '">' + esc(k.status) + "</span></td>" +
          "<td>" + used + '<div class="bar"><div style="width:' + pct + '%"></div></div></td>' +
          "<td class=\"mono\">" + esc(k.model || "") + "</td>" +
          '<td><button class="small" data-test="' + esc(k.id) + '">Test</button> ' +
          '<button class="small" data-models="' + esc(k.id) + '">' + modelsLabel + "</button> " +
          '<button class="small" data-toggle="' + esc(k.id) + '" data-active="' + (k.is_active ? "1" : "0") + '">' +
          (k.is_active ? "Disable" : "Enable") + "</button> " +
          '<button class="small" data-rotate="' + esc(k.id) + '">Rotate</button> ' +
          (renderSyncEnabled && !guestMode && k.provider !== "custom" && k.is_active &&
            (!k.model_scan || ["ready", "partial"].indexOf(k.model_scan.status) !== -1) ?
            '<button class="small" data-render-sync="' + esc(k.id) + '">Sync to Render</button> ' : "") +
          '<button class="small danger" data-delete="' + esc(k.id) + '">Delete</button></td></tr>');
        if (expandedKeys[k.id]) {
          rows.push('<tr class="detail-row"><td colspan="8">' + modelDetailHtml(k) + "</td></tr>");
        }
      });
    });
    $("keys-body").innerHTML = rows.join("") || '<tr><td colspan="8" class="muted">No matching keys.</td></tr>';
  }

  $("keys-search").addEventListener("input", function () { renderQuota(keysCache); });
  $("keys-status").addEventListener("change", function () { renderQuota(keysCache); });

  function renderCombos(combos) {
    $("combos-list").innerHTML = combos.map(function (c) {
      var steps = (c.steps || []).map(function (s) {
        var i = s.indexOf("/");
        var prov = i >= 0 ? s.slice(0, i) : s;
        var model = i >= 0 ? s.slice(i + 1) : "";
        return '<span class="step"><b>' + esc(prov) + '</b><span>' + esc(model) + "</span></span>";
      }).join('<span class="arrow">→</span>');
      return "<p><b>" + esc(c.name) + "</b> (" + esc(c.strategy) + ")</p>" +
        '<div class="chain">' + steps + "</div>";
    }).join("") || '<p class="muted">No combos yet.</p>';
  }

  // --- Keys page actions (delegated: rows are re-rendered) ---
  $("keys-body").addEventListener("click", async function (e) {
    var btn = e.target.closest("button");
    if (!btn) return;
    var id = btn.getAttribute("data-test") || btn.getAttribute("data-toggle") ||
             btn.getAttribute("data-rotate") || btn.getAttribute("data-delete") ||
             btn.getAttribute("data-models") || btn.getAttribute("data-verify") ||
             btn.getAttribute("data-probe") || btn.getAttribute("data-render-sync");
    if (!id) return;
    btn.disabled = true;
    try {
      if (btn.hasAttribute("data-render-sync")) {
        var syncResult = await api("/api/admin/keys/" + encodeURIComponent(id) + "/render-sync",
                                   { method: "POST", body: "{}" });
        var syncMsg = renderSyncBanner(syncResult && syncResult.render_sync);
        await loadAll();
        banner(syncMsg[0] || "Render sync finished.", syncMsg[1]);
      } else if (btn.hasAttribute("data-test")) {
        var res = await api("/api/admin/keys/" + encodeURIComponent(id) + "/test",
                            { method: "POST", body: "{}" });
        alert("Key test: " + (res.test_status || res.message || "unknown"));
        loadAll(); // refresh the dot immediately (it is stored on the row)
      } else if (btn.hasAttribute("data-verify")) {
        await api("/api/admin/keys/" + encodeURIComponent(id) + "/verify",
                  { method: "POST", body: "{}" });
        loadAll();
      } else if (btn.hasAttribute("data-probe")) {
        var probed = await api("/api/admin/keys/" + encodeURIComponent(id) + "/probe",
                               { method: "POST", body: "{}" });
        await loadAll();
        var results = (probed.probe && probed.probe.tested) || [];
        banner("Tested " + results.length + " response(s). " +
          ((probed.probe && probed.probe.remaining) || 0) + " listed models remain untested.", "info");
      } else if (btn.hasAttribute("data-models")) {
        if (expandedKeys[id]) { delete expandedKeys[id]; loadAll(); return; }
        expandedKeys[id] = true;
        loadAll();
        // Clicking a key verifies it: if its models were never
        // checked, run the check now (exactly once per expansion).
        var key = null;
        keysCache.forEach(function (k) { if (k.id === id) key = k; });
        if (key && (key.models_status || "unverified") === "unverified" && !verifyingKeys[id]) {
          verifyingKeys[id] = true;
          api("/api/admin/keys/" + encodeURIComponent(id) + "/verify",
              { method: "POST", body: "{}" })
            .then(function () { delete verifyingKeys[id]; loadAll(); })
            .catch(function (err) { delete verifyingKeys[id]; alert("Verify failed: " + err.message); });
        }
      } else if (btn.hasAttribute("data-toggle")) {
        var next = btn.getAttribute("data-active") !== "1";
        await api("/api/admin/keys/" + encodeURIComponent(id) + "/toggle",
                  { method: "POST", body: JSON.stringify({ is_active: next }) });
        loadAll();
      } else if (btn.hasAttribute("data-delete")) {
        if (!confirm("Delete this key? It leaves rotation immediately. This cannot be undone.")) return;
        var delRes = await api("/api/admin/keys/" + encodeURIComponent(id), { method: "DELETE" });
        // The mirror removes the matching Render env var too; a
        // failed mirror leaves the key deleted from Supabase but
        // possibly still in Render — say so plainly. The banner is
        // set AFTER loadAll() because a successful refresh clears
        // it (see loadAll).
        var delSync = renderSyncBanner(delRes && delRes.render_sync);
        await loadAll();
        if (delSync[0] && delRes.render_sync && delRes.render_sync.status !== "ok" &&
            delRes.render_sync.status !== "not_found") {
          banner("Key deleted from the gateway. " + delSync[0], delSync[1]);
        }
      } else if (btn.hasAttribute("data-rotate")) {
        var row = btn.closest("tr");
        var provider = row ? row.children[1].textContent : "";
        var label = row ? row.children[2].textContent : "";
        var fresh = prompt("Paste the NEW key for " + label + " (" + provider + "). The old key is deleted only after the new one validates.");
        if (!fresh) return;
        // Keep the old key until the replacement has produced at least
        // one real model response. Its scan runs in the background.
        var rotAdd = await api("/api/admin/keys", {
          method: "POST",
          body: JSON.stringify({ provider: provider, label: label, key: fresh.trim() }),
        });
        if (!rotAdd || !rotAdd.id) throw new Error("The new key was not saved.");
        expandedKeys[rotAdd.id] = true;
        var needsLiveProbe = ["openrouter", "nvidia_nim", "gemini"].indexOf(provider) !== -1;
        banner(needsLiveProbe ?
          "New key saved. Checking real model responses; the old key stays active until this passes." :
          "New key saved. Validating the provider; the old key stays active until validation passes.", "info");
        var rotScan = await waitForModelScan(rotAdd.id, 120000);
        if (!rotScan || ["ready", "partial"].indexOf(rotScan.status) === -1) {
          await loadAll();
          banner(rotScan && rotScan.status === "checking" ?
            "The new key is still being checked. The old key was kept; review the new key under Models." :
            (needsLiveProbe ?
              "No tested free model responded. The old key was kept in rotation." :
              "Provider validation failed. The old key was kept in rotation."), "error");
          return;
        }
        var rotDel = await api("/api/admin/keys/" + encodeURIComponent(id), { method: "DELETE" });
        var rotDelSync = renderSyncBanner(rotDel && rotDel.render_sync);
        await loadAll();
        var rotMsg = needsLiveProbe ?
          "Key rotated after the replacement returned a real response." :
          "Key rotated after the replacement passed provider validation.";
        if (rotScan.status === "partial") rotMsg += " Some listed candidates remain untested; only confirmed working models are exposed.";
        if (rotDelSync[1] === "error") rotMsg += " " + rotDelSync[0];
        banner(rotMsg, rotDelSync[1] === "error" ? "error" : "info");
      }
    } catch (err) { alert("Request failed: " + err.message); }
    finally { btn.disabled = false; }
  });

  $("ov-add-key-btn").addEventListener("click", function () { location.hash = "#/keys"; setTimeout(function () { $("add-key").focus(); }, 50); });
  $("ov-all-keys-btn").addEventListener("click", function () { location.hash = "#/keys"; });
  $("ov-central-key-btn").addEventListener("click", function () {
    location.hash = "#/keys";
    setTimeout(function () { $("central-name").focus(); }, 50);
  });

  async function waitForModelScan(keyId, maxWaitMs) {
    var started = Date.now();
    while (token && Date.now() - started < maxWaitMs) {
      var data = await api("/api/admin/keys");
      var list = data.keys || [];
      renderQuota(list);
      renderSetup(list);
      var key = list.find(function (k) { return k.id === keyId; });
      if (!key) return null;
      if (key.model_scan && key.model_scan.status !== "checking") return key.model_scan;
      await new Promise(function (resolve) { setTimeout(resolve, 3500); });
    }
    return { status: "checking", message: "Scan is still in progress." };
  }

  function watchModelScan(keyId) {
    waitForModelScan(keyId, 120000).then(async function (scan) {
      if (!token) return;
      await loadAll();
      if (scan && scan.status === "ready") {
        banner(scan.message || "Key verified and added to rotation.", "info");
      } else if (scan && scan.status === "partial") {
        banner((scan.message || "Some models passed the live check.") +
          " Untested candidates stay hidden from client model lists.", "info");
      } else if (scan && scan.status === "failed") {
        banner((scan.message || "Provider/model verification failed.") +
          " The key remains disabled; the previous working pool is untouched.", "error");
      } else {
        banner("Key check is still running. It stays out of rotation until the provider/model check completes.", "info");
      }
    }).catch(function (err) {
      banner("The key is saved; model check will resume when the dashboard reconnects. " + err.message, "info");
    });
  }

  // --- Add key / custom provider ---
  $("add-key-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("form-error").textContent = "";
    var btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      var added = await api("/api/admin/keys", {
        method: "POST",
        body: JSON.stringify({
          provider: $("add-provider").value,
          // Label is optional in the form; the backend requires one,
          // so default to the provider name. The model is always the
          // provider's default FREE model — there is no override here
          // on purpose (free-models-only routing must not be bypassed
          // by pointing a key at a paid model).
          label: $("add-label").value.trim() || $("add-provider").value,
          key: $("add-key").value, // sent once, over TLS; never stored in the browser
        }),
      });
      $("add-key").value = "";
      $("add-label").value = "";
      if (added && added.id) expandedKeys[added.id] = true;
      await loadAll();
      location.hash = "#/keys";
      if (added && added.model_scan && added.model_scan.status === "checking") {
        var addedNeedsLiveProbe = ["openrouter", "nvidia_nim", "gemini"].indexOf(added.provider) !== -1;
        banner(addedNeedsLiveProbe ?
          "Key saved securely. Testing the provider and free models in the background; it joins rotation only after a model returns a real response." :
          "Key saved securely. Provider validation is running in the background; it joins rotation only after validation passes.", "info");
        watchModelScan(added.id);
      } else {
        var sync = renderSyncBanner(added && added.render_sync);
        var msg = (added.is_active ? "Key added and ready." :
          "Key saved but remains disabled because its live model check did not pass.") +
          (sync[0] ? " " + sync[0] : "") + discoveryMsg(added && added.discovery);
        banner(msg, sync[1]);
      }
    } catch (err) { $("form-error").textContent = err.message; }
    finally { btn.disabled = false; }
  });

  $("add-provider-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    try {
      var addedProvider = await api("/api/admin/providers", {
        method: "POST",
        body: JSON.stringify({
          name: $("cp-name").value.trim(),
          base_url: $("cp-base-url").value.trim(),
          model: $("cp-model").value.trim(),
          key: $("cp-key").value,
        }),
      });
      banner("Custom provider added." + discoveryMsg(addedProvider && addedProvider.discovery), "info");
      loadAll();
      loadProviders();
    } catch (err) { alert("Add provider failed: " + err.message); }
  });

  // --- Central API keys (dashboard-generated client keys) ---
  // The full key is shown EXACTLY ONCE, in the warning box below.
  // It is never stored in the browser (not even localStorage) and
  // never appears in the list — only name, …last4, dates, uses.
  async function loadCentralKeys() {
    if (centralKeysCache) renderCentralKeys(centralKeysCache);
    setRefreshing(true);
    try {
      var data = await api("/api/admin/central-keys");
      centralKeysCache = data.central_keys || [];
      renderCentralKeys(centralKeysCache);
      renderSetup(keysCache);
      $("central-keys-error").textContent = "";
    } catch (err) {
      if (!centralKeysCache) {
        $("central-keys-body").innerHTML = '<tr><td colspan="7" class="muted">Could not load central keys.</td></tr>';
      }
      $("central-keys-error").textContent = err.message;
    } finally { setRefreshing(false); }
  }

  function renderCentralKeys(list) {
    $("central-keys-body").innerHTML = list.map(function (k) {
      var badge = k.status === "active" ? "active" : (k.status === "revoked" ? "disabled" : "invalid");
      return "<tr><td>" + esc(k.name) + "</td>" +
        "<td class=\"mono\">sk-gw-…" + esc(k.key_last4 || "") + "</td>" +
        "<td>" + esc((k.created_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
        "<td>" + (k.last_used_at ? esc(k.last_used_at.replace("T", " ").slice(0, 19)) : "never") + "</td>" +
        "<td class=\"num\">" + (k.use_count || 0) + "</td>" +
        '<td><span class="badge ' + badge + '">' + esc(k.status) + "</span></td>" +
        '<td><button class="small danger" data-central-revoke="' + esc(k.id) + '"' +
        (k.status === "revoked" ? " disabled" : "") + ">Revoke</button></td></tr>";
    }).join("") || '<tr><td colspan="7" class="muted">No central keys yet — create one above.</td></tr>';
  }

  $("central-create-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("central-form-error").textContent = "";
    var btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      var res = await api("/api/admin/central-keys", {
        method: "POST",
        body: JSON.stringify({ name: $("central-name").value.trim() }),
      });
      $("central-name").value = "";
      // Show once: the only place the full value ever appears.
      $("central-once-key").textContent = res.key;
      show($("central-once"), true);
      centralKeysCache = null;
      loadCentralKeys();
      banner("Central key created — copy it now, it will never be shown again.", "info");
    } catch (err) { $("central-form-error").textContent = err.message; }
    finally { btn.disabled = false; }
  });

  $("central-once-copy").addEventListener("click", function () {
    copyText($("central-once-key").textContent, this);
  });

  $("central-keys-body").addEventListener("click", async function (e) {
    var btn = e.target.closest("button[data-central-revoke]");
    if (!btn) return;
    if (!confirm("Revoke this central key? Clients using it stop working immediately. This cannot be undone.")) return;
    btn.disabled = true;
    try {
      await api("/api/admin/central-keys/" + encodeURIComponent(btn.getAttribute("data-central-revoke")) + "/revoke",
                { method: "POST", body: "{}" });
      centralKeysCache = null;
      loadCentralKeys();
    } catch (err) { alert("Revoke failed: " + err.message); }
    finally { btn.disabled = false; }
  });

  // --- Providers & Fallback ---
  // Stale-while-revalidate: cached data renders instantly on click;
  // the two calls run in parallel (was: providers, then locks).
  async function loadProviders() {
    if (sectionCache.providers) renderProviders(sectionCache.providers);
    setRefreshing(true);
    try {
      var results = await Promise.all([
        api("/api/admin/providers"),
        api("/api/admin/locks"),
      ]);
      var data = { providers: results[0].providers || [], locks: results[1].locks || [] };
      sectionCache.providers = data;
      renderProviders(data);
    } catch (err) {
      if (!sectionCache.providers) {
        $("providers-grid").innerHTML = '<p class="error">Could not load providers: ' + esc(err.message) + "</p>";
      }
    } finally { setRefreshing(false); }
  }

  function renderProviders(data) {
    $("providers-grid").innerHTML = (data.providers || []).map(function (p) {
      return '<div class="card"><h3>' + esc(p.display_name || p.id) +
        ' <span class="badge ' + esc(p.category || "") + '">' + esc(p.category || "") + "</span></h3>" +
        "<p class=\"mono\">" + esc(p.default_model || "") + "</p>" +
        "<p>Daily limit: <b>" + (p.id === "gemini" ? "dynamic/project quota · 10 RPM Flash, 15 RPM Lite" : (p.daily_limit == null ? "none" : esc(p.daily_limit))) + "</b>" +
        (p.reset_clock ? " · resets " + esc(p.reset_clock) : "") + "<br>" +
        "Base URL: <span class=\"mono\">" + esc(p.base_url || "per-key") + "</span><br>" +
        "Status: " + (p.is_active ? "active" : "inactive") + "</p></div>";
    }).join("") || '<p class="muted">No providers yet.</p>';
    $("locks-body").innerHTML = (data.locks || []).map(function (l) {
      return "<tr><td class=\"mono\">" + esc(l.provider) + "/" + esc(l.model) + "</td>" +
        "<td class=\"mono\">" + esc((l.provider_key_id || "").slice(0, 8)) + "</td>" +
        "<td>" + esc((l.locked_until || "").replace("T", " ").slice(0, 19)) + "</td>" +
        "<td>" + esc(l.backoff_level) + "</td><td>" + esc(l.reason || "") + "</td></tr>";
    }).join("") || '<tr><td colspan="5" class="muted">No active locks — all models healthy.</td></tr>';
  }

  $("clear-locks-btn").addEventListener("click", async function () {
    try {
      var res = await api("/api/admin/clear-locks", { method: "POST", body: "{}" });
      banner("Cleared " + (res.cleared || 0) + " lock(s).", "info");
      loadAll(); loadProviders();
    } catch (err) { alert("Clear locks failed: " + err.message); }
  });

  // --- Usage ---
  // Stale-while-revalidate on the usage numbers; recent requests come
  // from the Database cache when present and are filled in from a
  // BACKGROUND database load otherwise — the usage tiles no longer
  // wait on the (heaviest) database call.
  async function loadUsage() {
    var period = $("usage-period").value;
    var cached = sectionCache.usage;
    if (cached && cached.period === period) renderUsage(cached.data);
    setRefreshing(true);
    try {
      var results = await Promise.all([
        api("/api/admin/usage?period=" + encodeURIComponent(period)),
        api("/api/admin/diagnostics"),
      ]);
      var data = results[0];
      sectionCache.usage = { period: period, data: data };
      renderUsage(data);
      renderDiagnostics(results[1]);
    } catch (err) {
      banner("Could not load usage: " + err.message, "error");
    } finally { setRefreshing(false); }
  }

  function renderDiagnostics(data) {
    diagnosticsCacheAt = Date.now();
    $("diag-success").textContent = data.successful + " / " + data.sample_size;
    $("diag-failed").textContent = data.failed + " / " + data.sample_size;
    var errors = data.errors || {};
    $("diag-errors").textContent = Object.keys(errors).map(function (key) {
      return key + ": " + errors[key];
    }).join(" · ") || "No failed attempts in this sample.";
    $("diag-traces").innerHTML = (data.fallback_traces || []).map(function (trace) {
      return '<div class="trace"><b>Request ' + esc(String(trace.request_id).slice(0, 8)) + '</b> · ' +
        (trace.steps || []).map(function (step) {
          return esc(step.provider + "/" + step.model + " (" + step.status_code +
            (step.duration_ms == null ? "" : ", " + step.duration_ms + " ms") + ")");
        }).join(" → ") + "</div>";
    }).join("");
    renderRecentRows($("usage-recent"), data.attempts || [], 25);
  }

  function renderUsage(data) {
    var t = data.totals || {};
    $("us-requests").textContent = t.requests ?? "–";
    $("us-tokens-in").textContent = t.tokens_in ?? "–";
    $("us-tokens-out").textContent = t.tokens_out ?? "–";
    $("us-cost").textContent = "Not tracked";
    $("usage-by-provider").innerHTML = Object.keys(data.by_provider || {}).map(function (k) {
      var v = data.by_provider[k];
      return "<tr><td>" + esc(k) + "</td><td class=\"num\">" + v.requests + "</td><td class=\"num\">" +
        v.tokens_in + "</td><td class=\"num\">" + v.tokens_out + "</td></tr>";
    }).join("") || '<tr><td colspan="4" class="muted">No usage in this period.</td></tr>';
    $("usage-by-model").innerHTML = Object.keys(data.by_model || {}).map(function (k) {
      var v = data.by_model[k];
      return "<tr><td class=\"mono\">" + esc(k) + "</td><td class=\"num\">" + v.requests + "</td><td class=\"num\">" +
        v.tokens_in + "</td><td class=\"num\">" + v.tokens_out + "</td></tr>";
    }).join("") || '<tr><td colspan="4" class="muted">No usage in this period.</td></tr>';
  }

  $("usage-period").addEventListener("change", loadUsage);

  function renderRecentRows(tbody, rows, limit) {
    var list = (rows || []).slice(0, limit);
    tbody.innerHTML = list.map(function (r) {
      var ok = r.status_code >= 200 && r.status_code < 300;
      return "<tr><td>" + esc((r.created_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
        '<td class="mono" title="' + esc(r.request_id || "") + '">' + esc((r.request_id || "–").slice(0, 8)) + "</td>" +
        "<td class=\"mono\">" + esc(r.provider) + "/" + esc(r.model) + "</td>" +
        '<td class="num">' + (r.duration_ms == null ? "–" : esc(r.duration_ms) + " ms") + "</td>" +
        "<td class=\"num\">" + (r.prompt_tokens == null ? "–" : r.prompt_tokens) + "</td>" +
        "<td class=\"num\">" + (r.completion_tokens == null ? "–" : r.completion_tokens) + "</td>" +
        "<td>" + (ok ? "ok" : esc(r.status_code)) + "</td>" +
        "<td>" + esc(r.error_type || "") + "</td></tr>";
    }).join("") || '<tr><td colspan="8" class="muted">No requests yet.</td></tr>';
    // Overview mini-table reuses the same rows (5 columns).
    var ov = $("ov-recent");
    if (ov) {
      ov.innerHTML = list.map(function (r) {
        var ok = r.status_code >= 200 && r.status_code < 300;
        return "<tr><td>" + esc((r.created_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
          "<td class=\"mono\">" + esc(r.provider) + "/" + esc(r.model) + "</td>" +
          "<td class=\"num\">" + (r.prompt_tokens == null ? "–" : r.prompt_tokens) + "</td>" +
          "<td class=\"num\">" + (r.completion_tokens == null ? "–" : r.completion_tokens) + "</td>" +
          "<td>" + (ok ? "ok" : esc(r.status_code)) + "</td></tr>";
      }).join("") || '<tr><td colspan="5" class="muted">No requests yet.</td></tr>';
    }
  }

  // --- Database (read-only) ---
  // Stale-while-revalidate: the cached table list renders instantly
  // on click; fresh data loads in the background. The server now
  // answers this endpoint in one parallel wave (was 16 sequential
  // round-trips), so even a cold click is fast.
  async function loadDatabase(silent) {
    if (dbCache) renderDatabase(dbCache, silent);
    setRefreshing(true);
    try {
      var data = await api("/api/admin/database");
      dbCache = data;
      renderDatabase(data, silent);
      return data;
    } catch (err) {
      if (!silent && !dbCache) $("db-tables").innerHTML = '<p class="error">Could not load tables: ' + esc(err.message) + "</p>";
      return dbCache;
    } finally { setRefreshing(false); }
  }

  function renderDatabase(data, silent) {
    $("db-tables").innerHTML = (data.tables || []).map(function (t) {
      return '<div class="card"><h3 class="mono">' + esc(t.name) + "</h3>" +
        "<p><b>" + t.count + "</b> row" + (t.count === 1 ? "" : "s") + "</p>" +
        '<p class="muted">' + esc(t.description || "") + "</p>" +
        '<button class="small" data-db-table="' + esc(t.name) + '">Browse rows</button></div>';
    }).join("");
    if (!silent) show($("db-detail"), false);
  }

  $("db-tables").addEventListener("click", function (e) {
    var btn = e.target.closest("button[data-db-table]");
    if (!btn || !dbCache) return;
    var name = btn.getAttribute("data-db-table");
    var table = (dbCache.tables || []).find(function (t) { return t.name === name; });
    if (!table) return;
    $("db-detail-title").textContent = name + " — " + table.count + " row(s), newest " + table.rows.length + " shown";
    $("db-detail-head").innerHTML = "<tr>" + (table.columns || []).map(function (c) {
      return "<th>" + esc(c) + "</th>";
    }).join("") + "</tr>";
    $("db-detail-body").innerHTML = (table.rows || []).map(function (r) {
      return "<tr>" + (table.columns || []).map(function (c) {
        return "<td>" + esc(formatCell(r[c])) + "</td>";
      }).join("") + "</tr>";
    }).join("") || '<tr><td class="muted">No rows.</td></tr>';
    show($("db-detail"), true);
    $("db-detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  function formatCell(v) {
    if (v == null) return "—";
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }

  // --- Settings ---
  // Stale-while-revalidate: cached settings render instantly on click.
  async function loadSettings() {
    if (sectionCache.settings) renderSettings(sectionCache.settings);
    setRefreshing(true);
    try {
      var data = await api("/api/admin/settings");
      var s = data.settings || {};
      settingsCache = s;
      sectionCache.settings = s;
      renderSettings(s);
    } catch (err) {
      if (!sectionCache.settings) {
        $("settings-table").innerHTML = '<tr><td colspan="2" class="error">Could not load settings: ' + esc(err.message) + "</td></tr>";
      }
    } finally { setRefreshing(false); }
  }

  function renderSettings(s) {
    var paid = s.paid_fallback_enabled || {};
    $("paid-fallback-toggle").checked = !!paid.grok;
    var budget = s.central_key_daily_budget || {};
    $("budget-input").value = budget.requests_per_day || 500;
    var rows = [
      ["Fallback strategy", JSON.stringify(s.fallback_strategy || {})],
      ["Paid fallback (Grok)", paid.grok ? "enabled" : "disabled"],
      ["Central-key daily budget", (budget.requests_per_day || 500) + " requests/day"],
      ["OpenRouter reset", "00:00 UTC = 05:30 IST (computed, not polled)"],
    ];
    $("settings-table").innerHTML = rows.map(function (r) {
      return "<tr><td>" + esc(r[0]) + "</td><td class=\"mono\">" + esc(r[1]) + "</td></tr>";
    }).join("");
  }

  async function loadGuests() {
    try {
      var data = await api("/api/admin/guests");
      $("guests-body").innerHTML = (data.guests || []).map(function (g) {
        return "<tr><td>" + esc(g.email) + "</td><td>" +
          (g.is_active ? "Active" : "Disabled") + "</td><td>" +
          (g.is_active ? '<button class="small danger" data-disable-guest="' + esc(g.user_id) + '">Disable</button>' : "–") +
          "</td></tr>";
      }).join("") || '<tr><td colspan="3" class="muted">No personal logins yet.</td></tr>';
    } catch (err) {
      $("guests-body").innerHTML = '<tr><td colspan="3" class="error">Could not load personal workspaces. Apply migration 005 if needed.</td></tr>';
    }
  }

  $("guest-create-form").addEventListener("submit", async function (event) {
    event.preventDefault();
    var button = event.target.querySelector("button[type=submit]");
    button.disabled = true;
    $("guest-error").textContent = "";
    show($("guest-once"), false);
    try {
      var created = await api("/api/admin/guests", {
        method: "POST", body: JSON.stringify({ email: $("guest-email").value.trim() }),
      });
      $("guest-once-email").textContent = created.email;
      $("guest-once-password").textContent = created.password;
      $("guest-email").value = "";
      show($("guest-once"), true);
      loadGuests();
    } catch (err) { $("guest-error").textContent = err.message; }
    finally { button.disabled = false; }
  });

  $("guest-copy").addEventListener("click", function () {
    copyText($("guest-once-password").textContent, this);
  });

  $("guests-body").addEventListener("click", async function (event) {
    var button = event.target.closest("button[data-disable-guest]");
    if (!button || !confirm("Disable this login and its central keys immediately?")) return;
    button.disabled = true;
    try {
      await api("/api/admin/guests/" + encodeURIComponent(button.getAttribute("data-disable-guest")) + "/disable",
                { method: "POST", body: "{}" });
      loadGuests();
    } catch (err) { alert("Could not disable login: " + err.message); button.disabled = false; }
  });

  $("paid-fallback-toggle").addEventListener("change", async function (e) {
    try {
      await api("/api/admin/settings", {
        method: "POST",
        body: JSON.stringify({ paid_fallback_enabled: { grok: e.target.checked } }),
      });
      banner("Paid fallback (Grok) " + (e.target.checked ? "enabled" : "disabled") + ".", "info");
      loadAll();
    } catch (err) { alert("Setting failed: " + err.message); e.target.checked = !e.target.checked; }
  });

  $("budget-save-btn").addEventListener("click", async function () {
    var n = parseInt($("budget-input").value, 10);
    if (!n || n < 1) { alert("Enter a whole number of requests per day."); return; }
    try {
      await api("/api/admin/settings", {
        method: "POST",
        body: JSON.stringify({ central_key_daily_budget: { requests_per_day: n } }),
      });
      banner("Daily budget saved: " + n + " requests/day.", "info");
    } catch (err) { alert("Save failed: " + err.message); }
  });

  // --- Central key ---
  function renderCentral() {
    $("central-base-url").textContent = API || "(gateway URL not configured)";
    $("central-curl").textContent = "curl " + (API || "<gateway>") + "/v1/chat/completions \\\n" +
      '  -H "Authorization: Bearer <central-key>" \\\n' +
      '  -H "Content-Type: application/json" \\\n' +
      '  -d \'{"model": "chat", "messages": [{"role": "user", "content": "Hello"}]}\'';
    $("central-js").textContent =
      "const apiKey = process.env.LITE_LLM_API_KEY;\n" +
      "const response = await fetch(" + JSON.stringify((API || "<gateway>") + "/v1/chat/completions") + ", {\n" +
      "  method: \"POST\",\n" +
      "  headers: { \"Authorization\": \"Bearer \" + apiKey, \"Content-Type\": \"application/json\" },\n" +
      "  body: JSON.stringify({ model: \"chat\", messages: [{ role: \"user\", content: \"Hello\" }] })\n" +
      "});\nconsole.log(await response.json());";
    loadCentralModels();
  }

  // What a central key exposes: the same GET /v1/models list a
  // client (e.g. AntiGravity's model picker) sees when it pastes
  // a central key. The first entry is the fallback chain itself.
  async function loadCentralModels() {
    var el = $("central-models-list");
    if (!el) return;
    if (centralModelsCache) { renderCentralModels(centralModelsCache); return; }
    el.innerHTML = '<li class="muted">Loading…</li>';
    try {
      var data = await api("/api/admin/central-key-models");
      centralModelsCache = data;
      renderCentralModels(data);
    } catch (err) {
      el.innerHTML = '<li class="muted">Could not load the model list: ' + esc(err.message) + "</li>";
    }
  }

  function renderCentralModels(data) {
    var el = $("central-models-list");
    if (!el) return;
    var models = (data && data.models) || [];
    if (!models.length) {
      el.innerHTML = '<li class="muted">No models yet — add an upstream key first.</li>';
      return;
    }
    el.innerHTML = models.map(function (m, i) {
      var note = i === 0 && m.id === "chat" ? ' <span class="muted">— the fallback chain (recommended)</span>' : "";
      return "<li><code>" + esc(m.id) + "</code>" + note + "</li>";
    }).join("");
  }

  function copyText(text, btn) {
    function done() { if (btn) { var t = btn.textContent; btn.textContent = "Copied"; setTimeout(function () { btn.textContent = t; }, 1200); } }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { prompt("Copy:", text); });
    } else { prompt("Copy:", text); }
  }
  $("copy-base-url").addEventListener("click", function () { copyText(API || "", this); });
  $("copy-curl").addEventListener("click", function () { copyText($("central-curl").textContent, this); });
  $("copy-central-js").addEventListener("click", function () { copyText($("central-js").textContent, this); });

  // --- OpenRouter reset countdown: 00:00 UTC = 05:30 IST, computed locally.
  // OpenRouter exposes no reset API; this is arithmetic, not a poll.
  function updateResetCountdown() {
    var now = new Date();
    var next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0));
    var ms = next - now;
    var h = Math.floor(ms / 3600000), m = Math.floor(ms % 3600000 / 60000), s = Math.floor(ms % 60000 / 1000);
    var el = $("ov-reset");
    if (el) el.textContent = h + "h " + String(m).padStart(2, "0") + "m " + String(s).padStart(2, "0") + "s";
  }

  // --- restore the session after a refresh (sessionStorage) ---
  // A valid saved token enters the app directly; an expired one
  // is refreshed once via the refresh token; anything else shows
  // the login screen as before.
  (async function restoreSession() {
    var saved = loadSession();
    if (!saved || !saved.access_token) return;
    if (!(await loadPublicConfig())) return;
    token = saved.access_token;
    refreshToken = saved.refresh_token || null;
    tokenExpiresAt = saved.expires_at || 0;
    email = saved.email || "";
    if (tokenExpiresAt && Date.now() > tokenExpiresAt - 60000) {
      if (!refreshToken || !(await refreshAccessToken())) {
        token = null;
        refreshToken = null;
        saveSession();
        return;
      }
    }
    enterApp();
  })();

  updateResetCountdown();
})();
