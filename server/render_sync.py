"""Mirror dashboard-added upstream keys into Render env vars.

The owner asked (2026-11-28, voice call): from now on, every key he
adds in the admin dashboard must ALSO be saved to Render env vars
automatically — the backend syncs it, so Render holds the same keys
and he never has to add keys in Render directly again.

Design (the rules that matter — see the task and ARCHITECTURE.md):

* Supabase stays the source of truth. A dashboard-added key joins
  rotation immediately from Supabase, with no redeploy. Render is
  only a best-effort MIRROR: a copy of the key in an env var so a
  gateway restart can re-seed it (see server/seed.py) and so the
  Render env list stays the complete record of the key pool.
* If the mirror fails for any reason (no token, network, API error),
  the dashboard add STILL succeeds — the key works from Supabase —
  and the response carries a ``render_sync`` object saying what
  happened, so the panel can show a clear warning instead of
  failing silently.
* Render's PUT /services/{id}/env-vars REPLACES the whole env list
  — a partial PUT once wiped LITELLM_MASTER_KEY. This module only
  ever PUTs a list built by GET-then-merge: read the current list,
  change one entry, send the FULL list back. There is exactly one
  PUT call site (``put_env``); tests pin that it always receives
  the merged full list.
* Slot allocation: env names OPENROUTER_API_KEY_1/2/3,
  NVIDIA_API_KEY_1/2/3, GEMINI_API_KEY_1/2/3 (the legacy unnumbered
  NVIDIA_API_KEY / GEMINI_API_KEY are slot 1), plus XAI_API_KEY
  (single slot — Grok is a paid fallback, off by default). A slot
  holding the SAME key value is reused, never duplicated; otherwise
  the next free numbered slot is used; if all slots are full the
  sync reports ``slots_full`` and nothing is overwritten.
* Deletion mirrors the same rule in reverse: the env var is removed
  ONLY when its value matches the deleted key exactly — a var whose
  value differs is never touched.
* The Render API token comes from the RENDER_API_KEY env var on the
  gateway service (the owner adds his existing Render API key there
  once). Without it the sync is disabled and the panel says so.
  The token value is NEVER logged and NEVER appears in any message
  this module returns — error messages carry only the HTTP method,
  path and status.
* Setting env vars triggers a Render redeploy (the service
  restarts; ~30-60 s cold start on the free tier). That is a
  Render behaviour, not something this module can avoid — the
  panel tells the user about it.

Stdlib only (urllib), like server/supabase_client.py. The HTTP
layer is injectable (``_request``) so tests run with no network.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

log = logging.getLogger("lite-llm.render_sync")

RENDER_API_BASE_DEFAULT = "https://api.render.com/v1"

# Provider -> env-var slots, in fill order. The legacy unnumbered
# NVIDIA_API_KEY / GEMINI_API_KEY are slot 1 (same as seed.py's
# ENV_KEYS). Custom providers have no slot: seed.py never seeds
# them from env, so a Render copy would be dead weight — they stay
# Supabase-only and sync reports "skipped".
PROVIDER_ENV_SLOTS: dict[str, list[str]] = {
    "openrouter": [
        "OPENROUTER_API_KEY_1",
        "OPENROUTER_API_KEY_2",
        "OPENROUTER_API_KEY_3",
    ],
    "nvidia_nim": ["NVIDIA_API_KEY", "NVIDIA_API_KEY_2", "NVIDIA_API_KEY_3"],
    "gemini": ["GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3"],
    "xai": ["XAI_API_KEY"],
}


class RenderSyncError(Exception):
    """A Render API call failed. The message carries only the HTTP
    method, path and status — never a key or token value."""


class RenderSync:
    """Best-effort mirror of upstream keys into Render env vars."""

    def __init__(
        self,
        api_key: str,
        service_id: str,
        *,
        base_url: str = RENDER_API_BASE_DEFAULT,
        timeout: int = 10,
        _request=None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.service_id = (service_id or "").strip()
        self.base_url = (base_url or RENDER_API_BASE_DEFAULT).rstrip("/")
        self.timeout = timeout
        self._request = _request or self._http

    # -- state ---------------------------------------------------------
    @property
    def enabled(self) -> bool:
        """True only when a token AND a service id are configured."""
        return bool(self.api_key and self.service_id)

    def status(self) -> dict:
        """Public status for the admin panel (no secrets in it)."""
        return {
            "enabled": self.enabled,
            "service_id": self.service_id if self.enabled else None,
        }

    # -- low-level ------------------------------------------------------
    def _http(self, method: str, path: str, body: object | None = None) -> object:
        url = self.base_url + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.api_key}")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with _no_redirect_opener().open(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            # Never include the response body: Render error payloads
            # can echo request data, and request data here is a key.
            raise RenderSyncError(
                f"Render API {method} {path} -> HTTP {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RenderSyncError(
                f"Render API {method} {path} -> network error: {exc.reason}"
            ) from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise RenderSyncError(
                f"Render API {method} {path} -> unreadable response"
            ) from exc

    # -- env-var list (GET-then-merge; the ONLY PUT is put_env) ---------
    # Render paginates this list: each item carries a ``cursor`` and
    # the last item's cursor fetches the next page (empty page = end).
    # A single page is NOT guaranteed — the list is ~11 vars today but
    # grows with every synced key, and a partial list fed into the
    # merged PUT would silently DROP the missing vars (the
    # LITELLM_MASTER_KEY wipe). Follow cursors until an empty page,
    # a missing/repeated cursor, or the page cap.
    _MAX_ENV_PAGES = 50

    def list_env(self) -> list[dict]:
        """GET the service's env vars, normalised to [{"key", "value"}],
        following pagination cursors to the end of the list.

        Render returns [{"envVar": {"key", "value"}, "cursor"}];
        the cursor of the last item fetches the next page. Vars are
        deduplicated by key (a repeated page can never duplicate a
        var into the merged PUT)."""
        result: list[dict] = []
        seen_keys: set[str] = set()
        seen_cursors: set[str] = set()
        cursor: str | None = None
        for _ in range(self._MAX_ENV_PAGES):
            path = f"/services/{self.service_id}/env-vars"
            if cursor:
                path += "?cursor=" + urllib.parse.quote(cursor, safe="")
            raw = self._request("GET", path)
            items = raw if isinstance(raw, list) else []
            if not items:
                break
            for item in items:
                entry = item.get("envVar") or {} if isinstance(item, dict) else {}
                key = entry.get("key")
                if key and key not in seen_keys:
                    seen_keys.add(key)
                    result.append({"key": key, "value": entry.get("value") or ""})
            last = items[-1] if isinstance(items[-1], dict) else {}
            last_cursor = last.get("cursor") or None
            if not last_cursor or last_cursor in seen_cursors:
                break
            seen_cursors.add(last_cursor)
            cursor = last_cursor
        return result

    def put_env(self, variables: list[dict]) -> None:
        """PUT the FULL env-var list. This is the only place a PUT
        is built, and callers must pass the merged full list from
        list_env() — never a partial list. A partial PUT once wiped
        LITELLM_MASTER_KEY; see the module docstring."""
        body = [{"key": v["key"], "value": v["value"]} for v in variables]
        self._request("PUT", f"/services/{self.service_id}/env-vars", body=body)

    # -- slot allocation (pure: no I/O, unit-testable) ------------------
    @staticmethod
    def allocate_slot(
        provider: str, value: str, current: list[dict]
    ) -> tuple[str | None, str]:
        """Pick the env var for (provider, value) against the current
        list. Returns (env_var_name, reason) where reason is one of:
        "reused" (a slot already holds this exact value), "new"
        (next free numbered slot), "no_env_slot" (provider has no
        mirror slots, e.g. custom), "slots_full" (all 3 taken by
        other values — never overwrite)."""
        slots = PROVIDER_ENV_SLOTS.get(provider)
        if slots is None:
            return None, "no_env_slot"
        by_key = {v["key"]: v["value"] for v in current}
        for name in slots:
            if by_key.get(name) == value:
                return name, "reused"
        for name in slots:
            if name not in by_key or not by_key[name]:
                return name, "new"
        return None, "slots_full"

    # -- public operations (best-effort: never raise) ------------------
    def sync_add(self, provider: str, value: str) -> dict:
        """Mirror one upstream key into Render env vars. Returns a
        render_sync dict for the dashboard: status is "ok",
        "disabled" (no RENDER_API_KEY), "skipped" (no env slot for
        this provider), "slots_full" or "failed" (Render API error
        — the Supabase add already succeeded, the key is live)."""
        if not self.enabled:
            return {
                "status": "disabled",
                "env_var": None,
                "message": (
                    "Render sync is off — set RENDER_API_KEY on the "
                    "lite-llm-gateway service to mirror keys into "
                    "Render env vars automatically."
                ),
            }
        if provider not in PROVIDER_ENV_SLOTS:
            return {
                "status": "skipped",
                "env_var": None,
                "message": (
                    f"No Render env slot for provider {provider!r} — "
                    "the key is stored in Supabase only."
                ),
            }
        try:
            current = self.list_env()
            name, reason = self.allocate_slot(provider, value, current)
            if name is None:
                return {
                    "status": "slots_full",
                    "env_var": None,
                    "message": (
                        f"All Render env slots for {provider} are full "
                        f"({', '.join(PROVIDER_ENV_SLOTS[provider])}) — "
                        "the key is live from Supabase; free a slot in "
                        "Render or delete an old key first."
                    ),
                }
            if reason == "reused":
                return {
                    "status": "ok",
                    "env_var": name,
                    "message": f"Key is already mirrored in {name}; Render was not updated.",
                }
            merged = [dict(v) for v in current]
            for entry in merged:
                if entry["key"] == name:
                    entry["value"] = value
                    break
            else:
                merged.append({"key": name, "value": value})
            # Full-list PUT only — merged is the complete current
            # list with one entry changed/added.
            self.put_env(merged)
        except RenderSyncError as exc:
            log.warning("render sync (add %s) failed: %s", provider, exc)
            return {
                "status": "failed",
                "env_var": None,
                "message": (
                    f"Render sync failed ({exc}) — the key is live "
                    "from Supabase; it is NOT yet in Render env vars."
                ),
            }
        verb = "already in" if reason == "reused" else "saved to"
        return {
            "status": "ok",
            "env_var": name,
            "message": (
                f"Key {verb} Render env var {name}. Render redeploys "
                "the gateway on env changes (~30-60 s cold start)."
            ),
        }

    def sync_delete(self, provider: str, value: str) -> dict:
        """Remove the Render env var holding this key — ONLY when
        its value matches exactly. A var whose value differs is
        never touched. Returns a render_sync dict like sync_add."""
        if not self.enabled:
            return {
                "status": "disabled",
                "env_var": None,
                "message": (
                    "Render sync is off — the Render env var was not "
                    "checked; remove it in Render if it exists."
                ),
            }
        if provider not in PROVIDER_ENV_SLOTS:
            return {
                "status": "skipped",
                "env_var": None,
                "message": (
                    f"No Render env slot for provider {provider!r} — "
                    "nothing to remove from Render."
                ),
            }
        try:
            current = self.list_env()
            slots = set(PROVIDER_ENV_SLOTS[provider])
            target = next(
                (
                    v
                    for v in current
                    if v["key"] in slots and v["value"] == value
                ),
                None,
            )
            if target is None:
                return {
                    "status": "not_found",
                    "env_var": None,
                    "message": (
                        "No matching Render env var found — already "
                        "removed, or the key was never synced."
                    ),
                }
            merged = [v for v in current if v["key"] != target["key"]]
            # Full-list PUT only — merged is the complete current
            # list minus the one removed entry.
            self.put_env(merged)
        except RenderSyncError as exc:
            log.warning("render sync (delete %s) failed: %s", provider, exc)
            return {
                "status": "failed",
                "env_var": None,
                "message": (
                    f"Render sync failed ({exc}) — the key is deleted "
                    "from Supabase but may still be in Render env vars."
                ),
            }
        return {
            "status": "ok",
            "env_var": target["key"],
            "message": (
                f"Removed Render env var {target['key']}. Render "
                "redeploys the gateway on env changes."
            ),
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects on authenticated requests (Render's API
    should not redirect; a redirect would carry the Bearer token
    to a host that did not ask for it)."""

    def redirect_request(self, *args):  # noqa: D102 — stdlib name
        raise RenderSyncError("Render API redirected the request — refusing")


def _no_redirect_opener():
    return urllib.request.build_opener(_NoRedirect())
