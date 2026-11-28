"""Tests for AES-256-GCM key storage (server/crypto.py)."""
import unittest

from ..crypto import DecryptError, decrypt_key, encrypt_key, key_last4

KEY = bytes.fromhex("11" * 32)
OTHER_KEY = bytes.fromhex("22" * 32)


class TestCrypto(unittest.TestCase):
    def test_round_trip(self):
        blob = encrypt_key("sk-or-test-key-1234", KEY)
        self.assertEqual(decrypt_key(blob, KEY), "sk-or-test-key-1234")

    def test_ciphertext_is_not_plaintext(self):
        blob = encrypt_key("sk-or-test-key-1234", KEY)
        self.assertNotIn(b"sk-or-test-key-1234", blob)

    def test_same_key_encrypts_differently_each_time(self):
        # Random nonce: no two ciphertexts are equal.
        self.assertNotEqual(
            encrypt_key("same", KEY), encrypt_key("same", KEY)
        )

    def test_wrong_key_fails(self):
        blob = encrypt_key("sk-or-test-key-1234", KEY)
        with self.assertRaises(DecryptError):
            decrypt_key(blob, OTHER_KEY)

    def test_tampered_ciphertext_fails(self):
        blob = bytearray(encrypt_key("sk-or-test-key-1234", KEY))
        blob[-1] ^= 0x01
        with self.assertRaises(DecryptError):
            decrypt_key(bytes(blob), KEY)

    def test_short_key_rejected(self):
        with self.assertRaises(ValueError):
            encrypt_key("x", b"short")

    def test_key_last4(self):
        self.assertEqual(key_last4("sk-or-abcdefgh"), "efgh")
        self.assertEqual(key_last4("ab"), "ab")


if __name__ == "__main__":
    unittest.main()
