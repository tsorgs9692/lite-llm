# lite-llm — minimal-proxy gateway container
#
# ONE process, ONE port: the supervisor (server/supervisor.py)
# serves the gateway (router + admin API + direct upstream calls)
# on $PORT. There is no LiteLLM any more (removed 2026-11-28):
# the LiteLLM proxy alone idled at ~533 MB with no DB and ~586 MB
# with Postgres — over the 512 MB Render free tier — so the deploy
# was OOM-killed before LiteLLM ever bound a port. This stack
# measures ~40-60 MB.
#
# Base image: python:3.12-slim. The ONLY non-stdlib dependency is
# `cryptography` (AES-256-GCM for stored upstream keys), installed
# here with pip (slim HAS pip — the old two-stage build existed
# because the LiteLLM image was Chainguard Wolfi-based and had no
# pip; that image is gone, so the cryptobuilder stage is gone too).
# cryptography 50.0.2 is pinned; cffi is installed with it and
# works on this CPython, so nothing is stripped.
#
# Proxy config (keys are env vars only — no secrets in this image).
# Gateway server + its SQL migrations (Supabase holds the state,
# nothing is stored in the image).
#
# Render (and most hosts) inject $PORT; the gateway binds it.
# No --detailed_debug: never log prompt/response bodies.
#
# litellm_config.yaml is NOT copied into the image any more: it
# is kept in git for a week as a rollback, not used by the build.
FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir cryptography==50.0.2

COPY server /app/server
COPY supabase /app/supabase

# ThreadingHTTPServer: cap glibc arena growth (multi-threaded
# servers otherwise hold per-thread arenas; this keeps RSS tight).
ENV MALLOC_ARENA_MAX=2
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

ENTRYPOINT ["python3", "-m", "server.supervisor"]
