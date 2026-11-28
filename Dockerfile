# lite-llm — LiteLLM Proxy + gateway server container
#
# ONE process, TWO jobs: the supervisor (server/supervisor.py) starts
# LiteLLM on 127.0.0.1:4000 and serves the gateway (router + admin
# backend) on $PORT. One web service only — the free tier has no room
# for a second one. See ARCHITECTURE.md §"Why one service".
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
FROM ghcr.io/berriai/litellm:main-latest

WORKDIR /app

# Gateway server: stdlib-only except the `cryptography` package
# (AES-256-GCM for stored upstream keys). Pinned, like LiteLLM.
RUN pip install --no-cache-dir cryptography==50.0.2

# Proxy config (keys are env vars only — no secrets in this image).
COPY litellm_config.yaml /app/litellm_config.yaml
# Gateway server + its SQL migrations (the supervisor serves the
# gateway; Supabase holds the state, nothing is stored in the image).
COPY server /app/server
COPY supabase /app/supabase

# Render (and most hosts) inject $PORT; the gateway must bind it.
# LiteLLM binds 127.0.0.1:4000 internally (supervisor-owned).
# No --detailed_debug: never log prompt/response bodies.
CMD ["python3", "-m", "server.supervisor"]
