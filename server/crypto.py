"""App-layer AES-256-GCM encryption for upstream keys at rest.

Upstream keys are stored in Supabase as ciphertext only. Supabase
never sees a plaintext key — this is the deliberate difference from
9Router, which stores secrets unencrypted in a SQLite JSON blob.

Format (single bytes blob, safe to store in a bytea column):
    nonce (12 bytes) || ciphertext || tag (16 bytes, appended by AESGCM)

The nonce is random per encryption (os.urandom), so encrypting the
same key twice yields different ciphertext. The 32-byte key comes
from ENCRYPTION_KEY (64 hex chars) in the backend's environment only.
Losing it means losing every stored key — friends re-issue; there is
no recovery path by design.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_BYTES = 12


class DecryptError(Exception):
    """Raised when ciphertext cannot be decrypted (wrong key or tampered)."""


def encrypt_key(plaintext: str, key: bytes) -> bytes:
    """Encrypt an upstream API key. Returns nonce || ciphertext || tag."""
    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes")
    nonce = os.urandom(_NONCE_BYTES)
    aesgcm = AESGCM(key)
    sealed = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + sealed


def decrypt_key(blob: bytes, key: bytes) -> str:
    """Decrypt a blob produced by encrypt_key. Raises DecryptError."""
    if len(key) != 32:
        raise ValueError("AES key must be 32 bytes")
    if len(blob) <= _NONCE_BYTES + 16:
        raise DecryptError("ciphertext too short")
    nonce, sealed = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, sealed, None).decode("utf-8")
    except InvalidTag as exc:
        raise DecryptError("authentication failed — wrong key or tampered data") from exc


def key_last4(plaintext: str) -> str:
    """Last 4 characters of a key, for display only. Never log more."""
    return plaintext[-4:] if len(plaintext) >= 4 else plaintext


def sha256_hex(plaintext: str) -> str:
    """SHA-256 hex of a key, for storage/lookup of dashboard-generated
    central keys. Plain SHA-256 is the right choice here — the keys
    are 252-bit CSPRNG values, so there is nothing to guess and a slow
    hash (bcrypt/Argon2) would only burn CPU on every request and
    make indexed lookup impossible. See docs/api-keys-design.md."""
    import hashlib

    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
