"""Supervisor — one process, two servers, one public port.

Render's free web service runs ONE command and exposes ONE port
($PORT). The gateway needs two processes behind that port:

  1. LiteLLM Proxy on 127.0.0.1:4000 (the execution engine).
  2. The gateway server on $PORT (the front door: admin API,
     router wrapper, auth, proxy).

This module starts LiteLLM as a subprocess, waits for its /health
(up to 120 s), seeds the env keys into the rotation pool, syncs
LiteLLM deployments, then serves the gateway in-process. On
SIGTERM/SIGINT (Render stop/deploy) it terminates LiteLLM and
exits. LiteLLM's stdout/stderr are inherited so Render's log
stream shows both.

No process manager, no second service, no cron: the free tier
allows exactly one web service, and this fits inside it.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time
import urllib.request

from . import seed as seed_module
from .config import Config, ConfigError
from .gateway import Gateway, serve
from .store import SupabaseStore
from .supabase_client import SupabaseClient

log = logging.getLogger("lite-llm.supervisor")

LITELLM_PORT = 4000
STARTUP_WAIT_S = 120


def _wait_for_litellm(url: str, timeout_s: int = STARTUP_WAIT_S) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/health", timeout=5) as resp:
                if resp.status == 200:
                    return True
        except Exception:  # noqa: BLE001 — not up yet, keep waiting
            time.sleep(2)
    return False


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

    litellm_url = f"http://127.0.0.1:{LITELLM_PORT}"
    config.litellm_url = litellm_url

    litellm_cmd = [
        "litellm",
        "--config", config.litellm_config,
        "--port", str(LITELLM_PORT),
    ]
    log.info("starting LiteLLM: %s", " ".join(litellm_cmd))
    litellm_proc = subprocess.Popen(litellm_cmd)  # noqa: S603 — fixed command, no shell
    stopping = {"flag": False}

    def _shutdown(signum, _frame):
        stopping["flag"] = True
        log.info("signal %s received; stopping LiteLLM", signum)
        litellm_proc.terminate()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        if not _wait_for_litellm(litellm_url):
            log.error("LiteLLM did not become healthy within %ds", STARTUP_WAIT_S)
            litellm_proc.terminate()
            return 1
        log.info("LiteLLM is healthy on %s", litellm_url)

        # Seed env keys + sync deployments (best effort, never fatal).
        client = SupabaseClient(
            config.supabase_url or "",
            config.supabase_anon_key or "",
            config.supabase_service_role_key or "",
        )
        store = SupabaseStore(client)
        try:
            changed = seed_module.seed_env_keys(store, config.encryption_key)
            log.info("seeded %d env key(s) into the rotation pool", changed)
            from .litellm_client import LiteLLMClient

            synced = seed_module.sync_deployments(
                store,
                LiteLLMClient(litellm_url, config.litellm_master_key or ""),
                config.encryption_key,
            )
            log.info("synced %d missing LiteLLM deployment(s)", synced)
        except Exception:  # noqa: BLE001 — Supabase down: serve anyway
            log.exception("startup seeding failed (continuing without it)")

        gateway = Gateway(config, store)
        serve(gateway)
        return 0
    finally:
        if litellm_proc.poll() is None:
            litellm_proc.terminate()
            try:
                litellm_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                litellm_proc.kill()


if __name__ == "__main__":
    sys.exit(main())
