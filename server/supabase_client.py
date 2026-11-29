"""Supabase access over HTTPS with only the Python standard library.

Two surfaces, both server-side:
  * PostgREST (``{SUPABASE_URL}/rest/v1/<table>``) with the
    service-role key — the ONLY way the backend touches the gateway
    tables. RLS denies anon/authenticated on these tables, so the
    service key is required; it never leaves the server.
  * GoTrue (``{SUPABASE_URL}/auth/v1/user``) to verify an admin's
    JWT: Supabase validates the signature and returns the user.
    The backend never verifies JWTs itself and never sees the
    Supabase JWT secret.

No Postgres driver is used: PostgREST is enough for every operation
here, and one less dependency means one less thing to break on the
free tier. The price is that multi-table writes are sequential
calls, not one transaction — see store.py for how the usage ledger
stays consistent anyway (usage_history is the source of truth and
the ledger is a rebuildable aggregate).
"""
from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class SupabaseError(Exception):
    """A Supabase call failed. Carries the HTTP status when known."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


# A chat request makes ~17 sequential PostgREST calls (auth touch,
# combo, settings, locks, keys, daily counts, then usage/lock
# bookkeeping). The PostgREST edge intermittently resets a
# connection mid-call (observed live 2026-11-28: roughly 40% of
# chat requests died this way). Two things follow:
#
#  * Every transport failure must arrive as a SupabaseError, never
#    as a raw http.client exception. urllib raises
#    http.client.RemoteDisconnected / BadStatusLine / IncompleteRead
#    straight out of getresponse()/read() — none of them is a
#    URLError, so the old code let them escape the store layer.
#    One of them (RemoteDisconnected) subclasses
#    ConnectionResetError, which the gateway's handler mistook for
#    a client disconnect and silently dropped the request for.
#  * Reads are retried (idempotent — a GET that never answered can
#    simply run again). Writes are NOT retried: a lost response
#    after a committed write would double-apply on retry
#    (e.g. two usage_history rows for one request).
_READ_RETRIES = 2
_READ_RETRY_DELAYS_S = (0.2, 0.5)


def _is_transport_error(exc: BaseException) -> bool:
    """True for failures below HTTP: DNS/connect errors, timeouts,
    and connections the edge reset mid-response. HTTPError is NOT
    one — it carries a real PostgREST response (4xx/5xx) and must
    never be retried."""
    return isinstance(
        exc,
        (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError),
    )


class SupabaseClient:
    """Minimal PostgREST + GoTrue client (stdlib only)."""

    def __init__(
        self,
        base_url: str,
        anon_key: str,
        service_role_key: str,
        timeout: int = 30,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.anon_key = anon_key
        self.service_role_key = service_role_key
        self.timeout = timeout

    # -- low-level ----------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        *,
        body: object | None = None,
        params: dict | None = None,
        headers: dict | None = None,
        use_service_role: bool = True,
    ) -> object:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        key = self.service_role_key if use_service_role else self.anon_key
        data = None
        req_headers = {
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }
        if headers:
            req_headers.update(headers)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        # Reads retry on transport errors (see _is_transport_error);
        # writes run once — retrying a write whose response was lost
        # after commit would double-apply it.
        attempts = 1 + _READ_RETRIES if method == "GET" else 1
        raw: bytes | None = None
        for attempt in range(attempts):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                break
            except urllib.error.HTTPError as exc:
                # A real PostgREST response (4xx/5xx): never retry.
                detail = exc.read().decode("utf-8", "replace")[:500]
                raise SupabaseError(
                    f"{method} {path} -> HTTP {exc.code}: {detail}", status=exc.code
                ) from exc
            except Exception as exc:
                # Transport failure (reset connection, timeout, DNS):
                # retry a read, else surface as SupabaseError so the
                # store layer's fail-open paths apply instead of a
                # raw http.client exception escaping the request.
                if not _is_transport_error(exc):
                    raise
                if attempt < attempts - 1:
                    time.sleep(_READ_RETRY_DELAYS_S[attempt])
                    continue
                raise SupabaseError(f"{method} {path} -> network error: {exc}") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return raw.decode("utf-8", "replace")

    # -- PostgREST table helpers --------------------------------------
    def select(
        self,
        table: str,
        *,
        filters: dict | None = None,
        order: str | None = None,
        limit: int | None = None,
        columns: str = "*",
    ) -> list:
        """GET rows. filters map column -> 'eq.value' / 'gte.value' etc."""
        params: dict = {"select": columns}
        for column, predicate in (filters or {}).items():
            params[column] = predicate
        if order:
            params["order"] = order
        if limit is not None:
            params["limit"] = str(limit)
        result = self._request("GET", f"/rest/v1/{table}", params=params)
        return result if isinstance(result, list) else []

    def insert(self, table: str, row: dict, *, returning: str = "representation") -> dict:
        """POST one row. Returns the inserted row (PostgREST representation)."""
        headers = {"Prefer": f"return={returning}"}
        result = self._request("POST", f"/rest/v1/{table}", body=row, headers=headers)
        if isinstance(result, list):
            return result[0] if result else {}
        return result if isinstance(result, dict) else {}

    def update(self, table: str, filters: dict, patch: dict) -> list:
        """PATCH rows matching filters. Returns updated rows."""
        params = {column: predicate for column, predicate in filters.items()}
        result = self._request(
            "PATCH",
            f"/rest/v1/{table}",
            body=patch,
            params=params,
            headers={"Prefer": "return=representation"},
        )
        return result if isinstance(result, list) else []

    def upsert(
        self, table: str, row: dict, *, on_conflict: str, returning: str = "representation"
    ) -> dict:
        """POST with on_conflict resolution (PostgREST upsert)."""
        params = {"on_conflict": on_conflict}
        headers = {
            "Prefer": f"resolution=merge-duplicates,return={returning}",
        }
        result = self._request(
            "POST", f"/rest/v1/{table}", body=row, params=params, headers=headers
        )
        if isinstance(result, list):
            return result[0] if result else {}
        return result if isinstance(result, dict) else {}

    def delete(self, table: str, filters: dict) -> list:
        """DELETE rows matching filters. Returns deleted rows."""
        params = {column: predicate for column, predicate in filters.items()}
        result = self._request(
            "DELETE",
            f"/rest/v1/{table}",
            params=params,
            headers={"Prefer": "return=representation"},
        )
        return result if isinstance(result, list) else []

    def rpc(self, function: str, args: dict) -> object:
        """POST a Postgres function (reserved for future use)."""
        return self._request("POST", f"/rest/v1/rpc/{function}", body=args)

    # -- GoTrue ---------------------------------------------------------
    def verify_user(self, access_token: str) -> dict | None:
        """Validate a Supabase Auth JWT.

        Returns the user dict ({'id', 'email', ...}) when the token is
        valid, else None. The check is one HTTPS call to GoTrue, which
        owns signature verification — the gateway never handles the
        JWT secret.
        """
        if not access_token:
            return None
        req = urllib.request.Request(
            self.base_url + "/auth/v1/user",
            headers={
                "apikey": self.anon_key,
                "Authorization": f"Bearer {access_token}",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception:  # noqa: BLE001 — any failure means "not verified"
            return None

    def create_user(self, email: str, password: str) -> dict:
        """Owner-issued credential. GoTrue admin API; service key stays server-side."""
        result = self._request(
            "POST", "/auth/v1/admin/users",
            body={"email": email, "password": password, "email_confirm": True},
        )
        if not isinstance(result, dict) or not result.get("id"):
            raise SupabaseError("Auth user creation returned no user id")
        return result

    def delete_user(self, user_id: str) -> None:
        self._request("DELETE", "/auth/v1/admin/users/" + urllib.parse.quote(user_id, safe=""))

    def count(self, table: str, *, filters: dict | None = None, strict: bool = False) -> int:
        """Exact row count via Prefer: count=exact (Content-Range header).

        Filter values may be a list (e.g. ["gte.X", "lt.Y"]) — with
        doseq they expand to repeated query params, which PostgREST
        ANDs (the only way to express a two-sided range on one
        column through this interface).

        Returns 0 on any failure unless ``strict`` is set, in which
        case the failure raises SupabaseError (callers that must
        count correctly, like the daily-quota check, use strict and
        fall back explicitly instead of silently reading 0).
        """
        params: dict = {"select": "id"}
        for column, predicate in (filters or {}).items():
            params[column] = predicate
        url = self.base_url + f"/rest/v1/{table}?" + urllib.parse.urlencode(
            params, doseq=True
        )
        req = urllib.request.Request(
            url,
            headers={
                "apikey": self.service_role_key,
                "Authorization": f"Bearer {self.service_role_key}",
                "Prefer": "count=exact",
            },
            method="GET",
        )
        # A GET: retry transport errors (see _request); a real HTTP
        # response or a malformed count is answered once.
        for attempt in range(1 + _READ_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    content_range = resp.headers.get("Content-Range", "")
                total = content_range.rsplit("/", 1)[-1] if "/" in content_range else ""
                return int(total) if total.isdigit() else 0
            except urllib.error.HTTPError as exc:
                if strict:
                    raise SupabaseError(f"count {table} failed: {exc}") from exc
                return 0
            except ValueError as exc:
                if strict:
                    raise SupabaseError(f"count {table} failed: {exc}") from exc
                return 0
            except Exception as exc:
                if not _is_transport_error(exc):
                    raise
                if attempt < _READ_RETRIES:
                    time.sleep(_READ_RETRY_DELAYS_S[attempt])
                    continue
                if strict:
                    raise SupabaseError(f"count {table} failed: {exc}") from exc
                return 0
        return 0  # unreachable; the loop always returns or raises

    def ping(self) -> bool:
        """Cheap liveness check: can we reach PostgREST at all?"""
        try:
            self.select("combos", limit=1)
            return True
        except Exception:  # noqa: BLE001 — any failure means "unreachable"
            return False
