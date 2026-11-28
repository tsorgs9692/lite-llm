"""lite-llm gateway server — configuration.

All secrets come from the environment, never from files or code.
The gateway fails fast at startup when a required secret is missing
rather than serving half-broken traffic.

Environment variables (see .env.example for the full list):
  Required in production:
    SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY,
    ENCRYPTION_KEY (64 hex chars, AES-256), LITELLM_MASTER_KEY
    (the ONE central client key — the env name is kept so the
    Render contract does not change; in this build it is only a
    client key, compared locally).
  Optional:
    PORT (Render injects it; default 4000 for local dev),
    ADMIN_ALLOWED_ORIGINS (comma-separated, default "*"),
    GATEWAY_REQUEST_TIMEOUT (seconds, default 120).
    RENDER_API_KEY (Render API token — enables the dashboard ->
    Render env-var mirror, server/render_sync.py; optional, the
    gateway works without it and the panel says so),
    RENDER_SERVICE_ID (Render service id mirrored into; default
    is the lite-llm-gateway service),
    RENDER_API_BASE (Render API base URL; default
    https://api.render.com/v1).
"""
from __future__ import annotations

import os


class ConfigError(Exception):
    """Raised when the environment is missing something required."""


def _get(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name, default)
    if value is not None:
        value = value.strip()
    return value or None


def _get_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc


class Config:
    """Resolved, validated gateway configuration."""

    def __init__(self, require_secrets: bool = True) -> None:
        self.port = _get_int("PORT", 4000)
        self.supabase_url = _get("SUPABASE_URL")
        self.supabase_anon_key = _get("SUPABASE_ANON_KEY")
        self.supabase_service_role_key = _get("SUPABASE_SERVICE_ROLE_KEY")
        self.encryption_key_hex = _get("ENCRYPTION_KEY")
        self.litellm_master_key = _get("LITELLM_MASTER_KEY")
        self.admin_allowed_origins = _get("ADMIN_ALLOWED_ORIGINS") or "*"
        self.request_timeout = _get_int("GATEWAY_REQUEST_TIMEOUT", 120)
        # Render env-var mirror (server/render_sync.py). Optional:
        # without RENDER_API_KEY the mirror is disabled and the
        # panel says so; the gateway itself never needs it.
        self.render_api_key = _get("RENDER_API_KEY")
        self.render_service_id = (
            _get("RENDER_SERVICE_ID") or "srv-dc5c23c9v7es73a0lgu0"
        )
        self.render_api_base = _get("RENDER_API_BASE") or "https://api.render.com/v1"

        if require_secrets:
            missing = [
                name
                for name, value in (
                    ("SUPABASE_URL", self.supabase_url),
                    ("SUPABASE_ANON_KEY", self.supabase_anon_key),
                    ("SUPABASE_SERVICE_ROLE_KEY", self.supabase_service_role_key),
                    ("ENCRYPTION_KEY", self.encryption_key_hex),
                    ("LITELLM_MASTER_KEY", self.litellm_master_key),
                )
                if not value
            ]
            if missing:
                raise ConfigError(
                    "Missing required environment variables: " + ", ".join(missing)
                )
        if self.encryption_key_hex:
            self._validate_encryption_key()

    def _validate_encryption_key(self) -> None:
        """ENCRYPTION_KEY must be 64 hex chars = 32 bytes (AES-256)."""
        key = self.encryption_key_hex or ""
        if len(key) != 64:
            raise ConfigError("ENCRYPTION_KEY must be 64 hex characters (32 bytes)")
        try:
            raw = bytes.fromhex(key)
        except ValueError as exc:
            raise ConfigError("ENCRYPTION_KEY must be hex") from exc
        if len(raw) != 32:
            raise ConfigError("ENCRYPTION_KEY must decode to 32 bytes")

    @property
    def encryption_key(self) -> bytes:
        """Raw 32-byte AES key. Only call after validation."""
        if not self.encryption_key_hex:
            raise ConfigError("ENCRYPTION_KEY is not set")
        return bytes.fromhex(self.encryption_key_hex)

    def admin_origins(self) -> list[str]:
        """Allowed CORS origins for /api/admin/*. ['*'] means any origin."""
        if self.admin_allowed_origins.strip() == "*":
            return ["*"]
        return [
            origin.strip()
            for origin in self.admin_allowed_origins.split(",")
            if origin.strip()
        ]
