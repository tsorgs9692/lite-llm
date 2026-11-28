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
//      refreshes every 10 s. No manual refresh button is the primary
//      path. A loading state shows while fetching; an error banner
//      shows if the backend is unreachable.
//   4. ADD KEY. A dedicated form (Keys page) adds an upstream key
//      through POST /api/admin/keys. After it saves, the key appears
//      in the list and the count automatically on the next refresh.
//      A full key value is NEVER displayed back — only last-4.
//
// Auth: Supabase Auth via the GoTrue REST API directly (no JS SDK).
//   POST {supabaseUrl}/auth/v1/token?grant_type=password
// The access token lives in MEMORY ONLY (never localStorage) and is
// sent as Authorization: Bearer on every /api/admin/* call. The
// backend verifies the JWT and checks the `admins` table — a valid
// login that is not the admin gets 403.
// Supabase URL + anon key come from GET {gateway}/api/admin/config
// (public, anon key only) unless set in config.js.
// Keys are NEVER fetched to this page: the backend returns only
// last-4 + counters. Keys are sent to the backend only on add,
// over TLS, and are encrypted server-side before storage.

(function () {
  "use strict";
  var cfg = window.GATEWAY_ADMIN_CONFIG || {};
  var API = (cfg.apiBaseUrl || "").replace(/\/$/, "") || "";
  var SB_URL = (cfg.supabaseUrl || "").replace(/\/$/, "");
  var SB_ANON = cfg.supabaseAnonKey || "";
  var token = null; // in-memory only
  var email = "";
  var pollTimer = null;
  var countdownTimer = null;
  var dbCache = null; // last GET /api/admin/database payload
  var settingsCache = {};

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

  async function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (token) opts.headers["Authorization"] = "Bearer " + token;
    var res = await fetch(API + path, opts);
    var body = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error((body.error && body.error.message) || ("HTTP " + res.status));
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
    document.querySelectorAll("#nav .nav-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-route") === route);
    });
    document.querySelectorAll("#views [data-view]").forEach(function (s) {
      show(s, s.getAttribute("data-view") === route);
    });
    $("page-title").textContent = ROUTES[route];
    if (route === "usage") loadUsage();
    if (route === "database") loadDatabase();
    if (route === "settings") loadSettings();
    if (route === "providers") loadProviders();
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
    var cur = document.documentElement.getAttribute("data-theme");
    var next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("lite-llm-theme", next); } catch (err) { /* ignore */ }
  });

  // --- login (GoTrue REST, no SDK) ---
  $("login-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("login-error").textContent = "";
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
      email = em;
      $("admin-email").textContent = "Signed in as " + email;
      show($("view-login"), false);
      show($("sidebar"), true);
      show($("topbar"), true);
      show($("views"), true);
      if (location.hash !== "#/overview") location.hash = "#/overview";
      showRoute("overview");
      loadAll(); // auto-fetch immediately after login
      pollTimer = setInterval(loadAll, 10000); // auto-refresh every 10 s
      countdownTimer = setInterval(updateResetCountdown, 1000);
      updateResetCountdown();
    } catch (err) {
      $("login-error").textContent = "Sign-in failed: " + err.message;
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign in";
    }
  });

  $("signout-btn").addEventListener("click", function () {
    token = null;
    if (pollTimer) clearInterval(pollTimer);
    if (countdownTimer) clearInterval(countdownTimer);
    pollTimer = countdownTimer = null;
    show($("views"), false);
    show($("topbar"), false);
    show($("sidebar"), false);
    show($("view-login"), true);
    $("login-password").value = "";
    banner("");
  });

  // --- auto-fetch: overview + health on every poll ---
  async function loadAll() {
    try {
      var health = await api("/api/admin/health");
      setPill($("pill-gateway"), "gateway: ok", "ok");
      setPill($("pill-supabase"), "supabase: " + (health.supabase ? "connected" : "down"),
              health.supabase ? "ok" : "bad");
      var overview = await api("/api/admin/overview");
      banner("");
      renderOverview(overview);
    } catch (err) {
      setPill($("pill-gateway"), "gateway: unreachable", "bad");
      setPill($("pill-supabase"), "supabase: unknown", "mut");
      banner("Backend unreachable: " + err.message +
        " — the gateway sleeps after 15 min idle on Render free; wait ~30 s and it recovers on its own.", "error");
    }
  }

  function renderOverview(overview) {
    var keys = overview.keys || [];
    $("ov-keys").textContent = keys.length;
    $("ov-requests").textContent = overview.requests_today ?? "–";
    $("ov-provider").textContent = overview.active_provider ?? "–";
    $("ov-fallbacks").textContent = overview.fallback_events_today ?? "–";
    $("ov-keys-body").innerHTML = keys.map(function (k) {
      var used = k.daily_limit ? (k.daily_used + "/" + k.daily_limit) : (k.daily_used + "/?");
      return "<tr><td class=\"mono\">" + esc(k.litellm_deployment || k.id) + "</td>" +
        "<td>" + esc(k.provider) + "</td>" +
        "<td>…" + esc(k.key_last4 || "") + "</td>" +
        '<td><span class="badge ' + esc(k.status) + '">' + esc(k.status) + "</span></td>" +
        "<td>" + used + "</td></tr>";
    }).join("") || '<tr><td colspan="5" class="muted">No keys yet — add one below.</td></tr>';
    renderQuota(keys);
    renderCombos(overview.combos || []);
  }

  function renderQuota(keys) {
    $("quota-list").innerHTML = keys.map(function (k) {
      var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
      var hot = pct >= 90 ? " hot" : "";
      return '<div class="card"><b>' + esc(k.label) + '</b> <span class="muted">(' +
        esc(k.provider) + " · " + esc(k.litellm_deployment || "") + ")</span><br>" +
        (k.daily_used || 0) + "/" + (k.daily_limit || "?") + " today" +
        '<div class="bar' + hot + '"><div style="width:' + pct + '%"></div></div></div>';
    }).join("") || '<p class="muted">No keys yet.</p>';
    // Full keys table (Keys page) shares the same data.
    $("keys-body").innerHTML = keys.map(function (k) {
      var used = k.daily_limit ? (k.daily_used + "/" + k.daily_limit) : (k.daily_used + "/?");
      var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
      return "<tr><td class=\"mono\">" + esc(k.litellm_deployment || k.id) + "</td>" +
        "<td>" + esc(k.provider) + "</td><td>" + esc(k.label) + "</td>" +
        "<td>…" + esc(k.key_last4 || "") + "</td>" +
        '<td><span class="badge ' + esc(k.status) + '">' + esc(k.status) + "</span></td>" +
        "<td>" + used + '<div class="bar"><div style="width:' + pct + '%"></div></div></td>' +
        "<td class=\"mono\">" + esc(k.model || "") + "</td>" +
        '<td><button class="small" data-test="' + esc(k.id) + '">Test</button> ' +
        '<button class="small" data-toggle="' + esc(k.id) + '" data-active="' + (k.is_active ? "1" : "0") + '">' +
        (k.is_active ? "Disable" : "Enable") + "</button> " +
        '<button class="small" data-rotate="' + esc(k.id) + '">Rotate</button> ' +
        '<button class="small danger" data-delete="' + esc(k.id) + '">Delete</button></td></tr>';
    }).join("") || '<tr><td colspan="8" class="muted">No keys yet.</td></tr>';
  }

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
             btn.getAttribute("data-rotate") || btn.getAttribute("data-delete");
    if (!id) return;
    btn.disabled = true;
    try {
      if (btn.hasAttribute("data-test")) {
        var res = await api("/api/admin/keys/" + encodeURIComponent(id) + "/test",
                            { method: "POST", body: "{}" });
        alert("Key test: " + (res.test_status || res.message || "unknown"));
      } else if (btn.hasAttribute("data-toggle")) {
        var next = btn.getAttribute("data-active") !== "1";
        await api("/api/admin/keys/" + encodeURIComponent(id) + "/toggle",
                  { method: "POST", body: JSON.stringify({ is_active: next }) });
        loadAll();
      } else if (btn.hasAttribute("data-delete")) {
        if (!confirm("Delete this key? It leaves rotation immediately. This cannot be undone.")) return;
        await api("/api/admin/keys/" + encodeURIComponent(id), { method: "DELETE" });
        loadAll();
      } else if (btn.hasAttribute("data-rotate")) {
        var row = btn.closest("tr");
        var provider = row ? row.children[1].textContent : "";
        var label = row ? row.children[2].textContent : "";
        var fresh = prompt("Paste the NEW key for " + label + " (" + provider + "). The old key is deleted only after the new one validates.");
        if (!fresh) return;
        await api("/api/admin/keys", {
          method: "POST",
          body: JSON.stringify({ provider: provider, label: label, key: fresh.trim() }),
        });
        await api("/api/admin/keys/" + encodeURIComponent(id), { method: "DELETE" });
        loadAll();
      }
    } catch (err) { alert("Request failed: " + err.message); }
    finally { btn.disabled = false; }
  });

  $("ov-add-key-btn").addEventListener("click", function () { location.hash = "#/keys"; setTimeout(function () { $("add-key").focus(); }, 50); });
  $("ov-all-keys-btn").addEventListener("click", function () { location.hash = "#/keys"; });

  // --- Add key / custom provider ---
  $("add-key-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("form-error").textContent = "";
    var btn = e.target.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      await api("/api/admin/keys", {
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
      banner("Key added — it is in rotation now.", "info");
      loadAll();
    } catch (err) { $("form-error").textContent = err.message; }
    finally { btn.disabled = false; }
  });

  $("add-provider-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    try {
      await api("/api/admin/providers", {
        method: "POST",
        body: JSON.stringify({
          name: $("cp-name").value.trim(),
          base_url: $("cp-base-url").value.trim(),
          model: $("cp-model").value.trim(),
          key: $("cp-key").value,
        }),
      });
      banner("Custom provider added.", "info");
      loadAll();
      loadProviders();
    } catch (err) { alert("Add provider failed: " + err.message); }
  });

  // --- Providers & Fallback ---
  async function loadProviders() {
    try {
      var data = await api("/api/admin/providers");
      var locks = await api("/api/admin/locks");
      $("providers-grid").innerHTML = (data.providers || []).map(function (p) {
        return '<div class="card"><h3>' + esc(p.display_name || p.id) +
          ' <span class="badge ' + esc(p.category || "") + '">' + esc(p.category || "") + "</span></h3>" +
          "<p class=\"mono\">" + esc(p.default_model || "") + "</p>" +
          "<p>Daily limit: <b>" + (p.daily_limit == null ? "none" : esc(p.daily_limit)) + "</b>" +
          (p.reset_clock ? " · resets " + esc(p.reset_clock) : "") + "<br>" +
          "Base URL: <span class=\"mono\">" + esc(p.base_url || "per-key") + "</span><br>" +
          "Status: " + (p.is_active ? "active" : "inactive") + "</p></div>";
      }).join("") || '<p class="muted">No providers yet.</p>';
      $("locks-body").innerHTML = (locks.locks || []).map(function (l) {
        return "<tr><td class=\"mono\">" + esc(l.provider) + "/" + esc(l.model) + "</td>" +
          "<td class=\"mono\">" + esc((l.provider_key_id || "").slice(0, 8)) + "</td>" +
          "<td>" + esc((l.locked_until || "").replace("T", " ").slice(0, 19)) + "</td>" +
          "<td>" + esc(l.backoff_level) + "</td><td>" + esc(l.reason || "") + "</td></tr>";
      }).join("") || '<tr><td colspan="5" class="muted">No active locks — all models healthy.</td></tr>';
    } catch (err) {
      $("providers-grid").innerHTML = '<p class="error">Could not load providers: ' + esc(err.message) + "</p>";
    }
  }

  $("clear-locks-btn").addEventListener("click", async function () {
    try {
      var res = await api("/api/admin/clear-locks", { method: "POST", body: "{}" });
      banner("Cleared " + (res.cleared || 0) + " lock(s).", "info");
      loadAll(); loadProviders();
    } catch (err) { alert("Clear locks failed: " + err.message); }
  });

  // --- Usage ---
  async function loadUsage() {
    var period = $("usage-period").value;
    try {
      var data = await api("/api/admin/usage?period=" + encodeURIComponent(period));
      var t = data.totals || {};
      $("us-requests").textContent = t.requests ?? "–";
      $("us-tokens-in").textContent = t.tokens_in ?? "–";
      $("us-tokens-out").textContent = t.tokens_out ?? "–";
      $("us-cost").textContent = "$" + Number(t.cost_usd || 0).toFixed(4);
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
      // Recent requests come from the Database view's usage_history rows.
      var db = dbCache || await loadDatabase(true);
      var hist = db ? (db.tables || []).find(function (x) { return x.name === "usage_history"; }) : null;
      renderRecentRows($("usage-recent"), hist ? hist.rows : [], 6);
    } catch (err) {
      banner("Could not load usage: " + err.message, "error");
    }
  }

  $("usage-period").addEventListener("change", loadUsage);

  function renderRecentRows(tbody, rows, limit) {
    var list = (rows || []).slice(0, limit);
    tbody.innerHTML = list.map(function (r) {
      var ok = r.status_code >= 200 && r.status_code < 300;
      return "<tr><td>" + esc((r.created_at || "").replace("T", " ").slice(0, 19)) + "</td>" +
        "<td class=\"mono\">" + esc(r.provider) + "/" + esc(r.model) + "</td>" +
        "<td class=\"num\">" + (r.prompt_tokens == null ? "–" : r.prompt_tokens) + "</td>" +
        "<td class=\"num\">" + (r.completion_tokens == null ? "–" : r.completion_tokens) + "</td>" +
        "<td>" + (ok ? "ok" : esc(r.status_code)) + "</td>" +
        "<td>" + esc(r.error_type || "") + "</td></tr>";
    }).join("") || '<tr><td colspan="6" class="muted">No requests yet.</td></tr>';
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
  async function loadDatabase(silent) {
    try {
      var data = await api("/api/admin/database");
      dbCache = data;
      $("db-tables").innerHTML = (data.tables || []).map(function (t) {
        return '<div class="card"><h3 class="mono">' + esc(t.name) + "</h3>" +
          "<p><b>" + t.count + "</b> row" + (t.count === 1 ? "" : "s") + "</p>" +
          '<p class="muted">' + esc(t.description || "") + "</p>" +
          '<button class="small" data-db-table="' + esc(t.name) + '">Browse rows</button></div>';
      }).join("");
      if (!silent) show($("db-detail"), false);
      return data;
    } catch (err) {
      if (!silent) $("db-tables").innerHTML = '<p class="error">Could not load tables: ' + esc(err.message) + "</p>";
      return null;
    }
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
  async function loadSettings() {
    try {
      var data = await api("/api/admin/settings");
      var s = data.settings || {};
      settingsCache = s;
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
    } catch (err) {
      $("settings-table").innerHTML = '<tr><td colspan="2" class="error">Could not load settings: ' + esc(err.message) + "</td></tr>";
    }
  }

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
  }

  function copyText(text, btn) {
    function done() { if (btn) { var t = btn.textContent; btn.textContent = "Copied"; setTimeout(function () { btn.textContent = t; }, 1200); } }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { prompt("Copy:", text); });
    } else { prompt("Copy:", text); }
  }
  $("copy-base-url").addEventListener("click", function () { copyText(API || "", this); });
  $("copy-curl").addEventListener("click", function () { copyText($("central-curl").textContent, this); });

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

  updateResetCountdown();
})();
