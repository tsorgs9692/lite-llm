// lite-llm admin panel — app logic (vanilla JS, no build step, no SDK).
//
// STATUS: the /api/admin/* endpoints are BUILT (server/admin_api.py,
// unit-tested in server/tests/test_admin_api.py) but the panel is
// still UNTESTED against a live deployment. The UI structure, the
// GoTrue login flow and the countdown math are written from the
// research report (§6.3/§6.4) and the 9Router dashboard page list
// (§5.4). If a fetch below 404s against a live deploy, the panel
// shows its error state — check the gateway is running and
// GATEWAY_API_URL is set in admin/config.js.
//
// Auth: Supabase Auth via the GoTrue REST API directly (no JS SDK).
//   POST {supabaseUrl}/auth/v1/token?grant_type=password
//   { email, password } with headers apikey + Content-Type: application/json
// The access token lives in MEMORY ONLY (never localStorage) and is
// sent as Authorization: Bearer on every /api/admin/* call. The
// backend verifies the JWT and checks the `admins` table — a valid
// login that is not the admin gets 403.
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

  function $(id) { return document.getElementById(id); }
  function show(id, on) { $(id).classList.toggle("hidden", !on); }

  async function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (token) opts.headers["Authorization"] = "Bearer " + token;
    var res = await fetch(API + path, opts);
    var body = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error((body.error && body.error.message) || ("HTTP " + res.status));
    return body;
  }

  // --- Login (GoTrue REST, no SDK) ---
  $("login-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("login-error").textContent = "";
    var em = $("login-email").value.trim();
    var pw = $("login-password").value;
    try {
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
      show("login-view", false);
      show("dashboard-view", true);
      loadAll();
      setInterval(loadAll, 10000); // poll every 10 s; one admin, polling is fine
      setInterval(updateResetCountdown, 1000);
    } catch (err) {
      $("login-error").textContent = "Sign-in failed: " + err.message;
    }
  });

  $("signout-btn").addEventListener("click", function () {
    token = null;
    show("dashboard-view", false);
    show("login-view", true);
  });

  // --- Data loading (backend endpoints to be implemented) ---
  async function loadAll() {
    try {
      var overview = await api("/api/admin/overview");
      $("ov-requests").textContent = overview.requests_today ?? "–";
      $("ov-provider").textContent = overview.active_provider ?? "–";
      $("ov-fallbacks").textContent = overview.fallback_events_today ?? "–";
      renderKeys(overview.keys || []);
      renderQuota(overview.keys || []);
      renderCombos(overview.combos || []);
    } catch (err) {
      $("keys-body").innerHTML = '<tr><td colspan="7">Backend not reachable yet: ' +
        err.message + ' (admin API is the next build step — see README).</td></tr>';
    }
  }

  function renderKeys(keys) {
    $("keys-body").innerHTML = keys.map(function (k) {
      var used = k.daily_limit ? (k.daily_used + "/" + k.daily_limit) : (k.daily_used + "/?");
      var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
      return "<tr><td>" + esc(k.provider) + "</td><td>" + esc(k.label) + "</td>" +
        "<td>…" + esc(k.key_last4 || "") + "</td>" +
        '<td><span class="badge ' + esc(k.status) + '">' + esc(k.status) + "</span></td>" +
        "<td>" + used + '<div class="bar"><div style="width:' + pct + '%"></div></div></td>' +
        "<td>" + esc(k.last_error || "") + "</td>" +
        '<td><button data-test="' + esc(k.id) + '">Test</button> ' +
        '<button data-toggle="' + esc(k.id) + '" data-active="' + (k.is_active ? "1" : "0") + '">' +
        (k.is_active ? "Disable" : "Enable") + "</button></td></tr>";
    }).join("") || '<tr><td colspan="7" class="muted">No keys yet.</td></tr>';
  }

  // --- Per-key Test / enable-disable (delegated: rows are re-rendered). ---
  $("keys-body").addEventListener("click", async function (e) {
    var btn = e.target.closest("button");
    if (!btn) return;
    var id = btn.getAttribute("data-test") || btn.getAttribute("data-toggle");
    if (!id) return;
    btn.disabled = true;
    try {
      if (btn.hasAttribute("data-test")) {
        var res = await api("/api/admin/keys/" + encodeURIComponent(id) + "/test",
                            { method: "POST", body: "{}" });
        alert("Key test: " + (res.test_status || res.message || "unknown"));
      } else {
        var next = btn.getAttribute("data-active") !== "1";
        await api("/api/admin/keys/" + encodeURIComponent(id) + "/toggle",
                  { method: "POST", body: JSON.stringify({ is_active: next }) });
        loadAll(); // re-render: the button label + status flip together
      }
    } catch (err) { alert("Request failed: " + err.message); }
    finally { btn.disabled = false; }
  });

  function renderQuota(keys) {
    $("quota-list").innerHTML = keys.map(function (k) {
      var pct = k.daily_limit ? Math.min(100, Math.round(100 * k.daily_used / k.daily_limit)) : 0;
      return "<p>" + esc(k.label) + " (" + esc(k.provider) + ") — " +
        (k.daily_used || 0) + "/" + (k.daily_limit || "?") +
        ' <progress max="100" value="' + pct + '"></progress></p>';
    }).join("") || '<p class="muted">No keys yet.</p>';
  }

  function renderCombos(combos) {
    $("combos-list").innerHTML = combos.map(function (c) {
      return "<p><b>" + esc(c.name) + "</b> (" + esc(c.strategy) + "): " +
        (c.steps || []).map(esc).join(" → ") + "</p>";
    }).join("") || '<p class="muted">No combos yet.</p>';
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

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

  // --- Add key / custom provider / settings ---
  $("add-key-form").addEventListener("submit", async function (e) {
    e.preventDefault();
    $("form-error").textContent = "";
    try {
      await api("/api/admin/keys", {
        method: "POST",
        body: JSON.stringify({
          provider: $("add-provider").value,
          label: $("add-label").value.trim(),
          key: $("add-key").value, // sent once, over TLS; never stored in the browser
        }),
      });
      $("add-key").value = "";
      loadAll();
    } catch (err) { $("form-error").textContent = err.message; }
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
      loadAll();
    } catch (err) { alert("Add provider failed: " + err.message); }
  });

  $("paid-fallback-toggle").addEventListener("change", async function (e) {
    try {
      await api("/api/admin/settings", {
        method: "POST",
        body: JSON.stringify({ paid_fallback_enabled: { grok: e.target.checked } }),
      });
    } catch (err) { alert("Setting failed: " + err.message); e.target.checked = !e.target.checked; }
  });

  $("clear-locks-btn").addEventListener("click", async function () {
    try { await api("/api/admin/clear-locks", { method: "POST", body: "{}" }); loadAll(); }
    catch (err) { alert("Clear locks failed: " + err.message); }
  });

  updateResetCountdown();
})();
