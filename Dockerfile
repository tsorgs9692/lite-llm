# lite-llm — LiteLLM Proxy + gateway server container
#
# ONE process, TWO jobs: the supervisor (server/supervisor.py) starts
# LiteLLM on 127.0.0.1:4000 and serves the gateway (router + admin
# backend) on $PORT. One web service only — the free tier has no room
# for a second one. See ARCHITECTURE.md §"Why one service".
#
# WHY THE TWO-STAGE BUILD (fix 2026-11-28 — first Render deploy
# failed at `RUN pip install cryptography==50.0.2` with
# "/bin/sh: pip: not found", exit 127):
# The LiteLLM image is Chainguard Wolfi-based: it has NO `pip` binary
# (it installs deps with uv at build time; the runtime has python3
# via apk only). Stage 1 installs cryptography where pip exists
# (python:3.12-slim); stage 2 copies the installed package in and
# puts it on PYTHONPATH. cryptography ships an abi3 wheel, so it runs
# on any CPython 3.11+.
#
# SECURITY: pin an EXACT LiteLLM version + image digest before any
# production use. LiteLLM's 2026 record includes poisoned PyPI packages
# (1.82.7/1.82.8, Mar 2026), CVE-2026-114612 (privilege escalation) and
# an Oct 2026 unauthenticated file-read that exposed the master key.
# NEVER deploy :latest / main-latest long-term. How to pin:
#   docker pull ghcr.io/berriai/litellm:main-v1.XX.X
#   docker inspect --format='{{index .RepoDigests 0}}' <image>
#   # then replace the FROM line with image@sha256:<digest>
# The tag below is a deliberate placeholder: it builds today, but the
# release you pin must be a version you verified at build time.

# Stage 1 — install cryptography where pip exists.
# cryptography 50.x pulls in cffi, whose _cffi_backend .so is built for
# one CPython minor version (cp312 here) — but our gateway only uses
# AESGCM, which does not need cffi at runtime (verified locally), so
# strip cffi/pycparser out: the remaining cryptography wheel is abi3
# and loads on any CPython 3.11+, whatever Python the LiteLLM image
# ships.
FROM python:3.12-slim AS cryptobuilder
RUN pip install --no-cache-dir --target=/crypt cryptography==50.0.2 \
 && rm -rf /crypt/cffi /crypt/cffi-*.dist-info /crypt/pycparser* /crypt/_cffi_backend*

# Stage 2 — the LiteLLM image + our gateway server.
FROM ghcr.io/berriai/litellm:main-latest

WORKDIR /app

# Gateway server: stdlib-only except the `cryptography` package
# (AES-256-GCM for stored upstream keys). Pinned, like LiteLLM.
# Copied from stage 1; PYTHONPATH makes it importable for the
# supervisor (the image's own Python has no pip to install it with).
COPY --from=cryptobuilder /crypt /app/crypt
ENV PYTHONPATH=/app/crypt

# Proxy config (keys are env vars only — no secrets in this image).
COPY litellm_config.yaml /app/litellm_config.yaml
# Gateway server + its SQL migrations (the supervisor serves the
# gateway; Supabase holds the state, nothing is stored in the image).
COPY server /app/server
COPY supabase /app/supabase

# Render (and most hosts) inject $PORT; the gateway must bind it.
# LiteLLM binds 127.0.0.1:4000 internally (supervisor-owned).
# No --detailed_debug: never log prompt/response bodies.
#
# The LiteLLM image ships ENTRYPOINT docker/prod_entrypoint.sh, which
# would wrap our command (it execs `litellm "$@"`). The supervisor
# starts LiteLLM itself, so replace the entrypoint outright: the
# container runs exactly `python3 -m server.supervisor`.
ENTRYPOINT ["python3", "-m", "server.supervisor"]
