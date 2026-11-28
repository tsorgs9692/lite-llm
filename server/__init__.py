"""lite-llm gateway server package.

Run locally (development):
    python3 -m server.supervisor   # starts LiteLLM + gateway
    python3 -m server.gateway_dev  # gateway only, against a LiteLLM
                                   # already running on :4000 (see below)

The package is stdlib-only except server/crypto.py, which needs
``cryptography`` (AES-256-GCM) — installed in the Dockerfile.
"""
