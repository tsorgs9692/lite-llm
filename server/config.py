"""lite-llm gateway server — configuration.

All secrets come from the environment, never from files or code.
The gateway fails fast at startup when a required secret is missing
rather than serving half-broken traffic.

Environment variables (see .env.example for the full list):
  Required in production:
    SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY,
    ENCRYPTION_KEY (64 hex chars, AES-256), LITELLM_MASTER_KEY,
    DATABASE_URL (only LiteLLM needs it; the gateway itself talks
    to Supabase over HTTPS, not Postgres).
  Optional:
    PORT (Render injects it; default 4000 for local dev),
    LITELLM_URL (default http://127.0.0.1:4000 — LiteLLM runs as a
    subprocess on localhost, managed by server/supervisor.py),
    LITELLM_CONFIG (default /app/litellm_config.yaml),
    ADMIN_ALLOWED_ORIGINS (comma-separated, default "*"),
    GATEWAY_KEY_PROBE_TTL (seconds, default 60),
    GATEWAY_REQUEST_TIMEOUT (seconds, default 120).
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
        self.litellm_url = (_get("LITELLM_URL") or "http://127.0.0.1:4000").rstrip("/")
        self.litellm_config = _get("LITELLM_CONFIG") or "/app/litellm_config.yaml"
        self.supabase_url = _get("SUPABASE_URL")
        self.supabase_anon_key = _get("SUPABASE_ANON_KEY")
        self.supabase_service_role_key = _get("SUPABASE_SERVICE_ROLE_KEY")
        self.encryption_key_hex = _get("ENCRYPTION_KEY")
        self.litellm_master_key = _get("LITELLM_MASTER_KEY")
        self.database_url = _get("DATABASE_URL")
        self.admin_allowed_origins = _get("ADMIN_ALLOWED_ORIGINS") or "*"
        self.key_probe_ttl = _get_int("GATEWAY_KEY_PROBE_TTL", 60)
        self.request_timeout = _get_int("GATEWAY_REQUEST_TIMEOUT", 120)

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
