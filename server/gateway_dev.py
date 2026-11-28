"""Local development entrypoint: gateway only, no supervisor.

Starts just the gateway server on $PORT (default 4000). Uses an
in-memory store unless Supabase env vars are set, so the admin
API and router can be exercised without any cloud service.

    python3 -m server.gateway_dev

NOT for production: the supervisor (server/supervisor.py) is the
production entrypoint — it owns startup seeding.
"""
from __future__ import annotations

import logging
import os
import sys

from .config import Config, ConfigError
from .gateway import Gateway, serve
from .store import MemoryStore, SupabaseStore
from .supabase_client import SupabaseClient


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    try:
        config = Config(require_secrets=False)
    except ConfigError as exc:
        logging.error("configuration error: %s", exc)
        return 2
    if config.supabase_url and config.supabase_service_role_key:
        store = SupabaseStore(
            SupabaseClient(
                config.supabase_url,
                config.supabase_anon_key or "",
                config.supabase_service_role_key,
            )
        )
        logging.info("using Supabase store at %s", config.supabase_url)
    else:
        store = MemoryStore()
        logging.info("no Supabase env vars — using in-memory store (dev only)")
    if not config.encryption_key_hex:
        # Dev-only fallback key. NEVER used in production: the
        # supervisor requires ENCRYPTION_KEY via Config.
        os.environ["ENCRYPTION_KEY"] = "00" * 32
        config = Config(require_secrets=False)
    gateway = Gateway(config, store)
    serve(gateway)
    return 0


if __name__ == "__main__":
    sys.exit(main())
