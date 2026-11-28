"""lite-llm gateway server package.

Run locally (development):
    python3 -m server.supervisor   # the gateway on $PORT
    python3 -m server.gateway_dev  # gateway only, in-memory store

The package is stdlib-only except server/crypto.py, which needs
``cryptography`` (AES-256-GCM) — installed in the Dockerfile.
"""
