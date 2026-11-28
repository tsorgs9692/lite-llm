# lite-llm — LiteLLM Proxy container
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

# Proxy config (keys are env vars only — no secrets in this image).
COPY litellm_config.yaml /app/litellm_config.yaml

# Render (and most hosts) inject $PORT; LiteLLM must bind it.
# No --detailed_debug: never log prompt/response bodies.
CMD ["sh", "-c", "litellm --config /app/litellm_config.yaml --port ${PORT:-4000}"]
