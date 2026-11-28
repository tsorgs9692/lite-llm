"""Supervisor — the production entrypoint: one process, one port.

Render's free web service runs ONE command and exposes ONE port
($PORT). The gateway IS the API server: it serves the
OpenAI-compatible endpoints directly (stdlib HTTP server +
server/upstream.py) and the admin API in-process. There is no
second process and no subprocess to manage.

History: this used to start a LiteLLM Proxy subprocess on
127.0.0.1:4000 behind the gateway. LiteLLM was removed
2026-11-28 — the LiteLLM proxy alone idles at ~533 MB with no
DB and ~586 MB with Postgres, over the 512 MB Render free tier,
so the deploy was OOM-killed before LiteLLM ever bound a port.
The minimal proxy (this process) measures ~40-60 MB. The
LiteLLM config (litellm_config.yaml) is kept in git for a week
as a rollback, not in the image.

Startup order (what keeps the deploy alive):
  1. Bind $PORT FIRST — the gateway and its /health answer 200
     from the first second, so Render never sees "no open ports
     detected" while startup is still running.
  2. Seed the env keys into the rotation pool (best effort —
     Supabase down means serve anyway; the admin can add keys
     from the panel, and the router just has no keys until the
     tables exist).
  3. Serve until SIGTERM/SIGINT (Render stop/deploy), then
     shut the server down cleanly.
"""
from __future__ import annotations

import logging
import signal
import sys
import threading
import time

from . import seed as seed_module
from .config import Config, ConfigError
from .gateway import Gateway, make_server
from .store import SupabaseStore
from .supabase_client import SupabaseClient

log = logging.getLogger("lite-llm.supervisor")

# How often a failed startup seed retries (seconds). The seed is
# idempotent, so retrying is safe; the loop exits on the first
# success or when the process shuts down.
SEED_RETRY_INTERVAL_S = 60


def _seed_loop(store, encryption_key, stop_flag, interval_s=SEED_RETRY_INTERVAL_S):
    """Seed env keys, retrying until the first success.

    Supabase can be down exactly when the gateway boots (a deploy
    during a Supabase blip, a cold start). The old code tried once
    and never retried, so the gateway served with no keys until the
    next deploy — and the router 503'd every chat request. This
    loop retries every ``interval_s`` until a seed attempt succeeds
    (seed_env_keys is idempotent), then exits. Runs on a daemon
    thread; the stop flag ends it on shutdown.
    """
    while not stop_flag["flag"]:
        try:
            changed = seed_module.seed_env_keys(store, encryption_key)
            log.info("seeded %d env key(s) into the rotation pool", changed)
            return
        except Exception:  # noqa: BLE001 — Supabase down: retry, don't die
            log.exception(
                "startup seeding failed; retrying in %ss", interval_s
            )
        for _ in range(int(interval_s)):
            if stop_flag["flag"]:
                return
            time.sleep(1)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    try:
        config = Config(require_secrets=True)
    except ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2

    # Bind $PORT FIRST: the gateway (and its /health) is the
    # process Render health-checks. Starting it here is what
    # stops the "no open ports detected" restarts.
    client = SupabaseClient(
        config.supabase_url or "",
        config.supabase_anon_key or "",
        config.supabase_service_role_key or "",
        timeout=10,
    )
    store = SupabaseStore(client)
    gateway = Gateway(config, store)
    server = make_server(gateway)
    server_thread = threading.Thread(
        target=server.serve_forever, daemon=True, name="gateway-http"
    )
    server_thread.start()
    log.info("gateway listening on 0.0.0.0:%d (minimal proxy, no LiteLLM)", config.port)

    stopping = {"flag": False}

    def _shutdown(signum, _frame):
        stopping["flag"] = True
        log.info("signal %s received; stopping gateway", signum)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    # Seed env keys into the rotation pool (best effort, never fatal).
    # A daemon thread retries until the first success, so a Supabase
    # blip at boot time cannot leave the gateway keyless until the
    # next deploy — see _seed_loop.
    seed_thread = threading.Thread(
        target=_seed_loop,
        args=(store, config.encryption_key, stopping),
        daemon=True,
        name="seed-retry",
    )
    seed_thread.start()

    # Block on the gateway server until a shutdown signal arrives.
    try:
        while not stopping["flag"]:
            server_thread.join(timeout=1)
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
