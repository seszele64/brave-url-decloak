import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from brave_url_decloak import aes_gcm_decrypt


def test_aes_gcm_decrypt_roundtrips_synthetic_caller_supplied_key():
    key = bytes(range(32))
    nonce = bytes(range(12))
    plaintext = b"synthetic plaintext, not a brave payload"
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    assert aes_gcm_decrypt(key=key, nonce=nonce, ciphertext=ciphertext) == plaintext


def test_aes_gcm_decrypt_accepts_another_synthetic_key_without_derivation():
    key = bytes(reversed(range(32)))
    nonce = bytes(reversed(range(12)))
    plaintext = b"x"
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    assert aes_gcm_decrypt(key=key, nonce=nonce, ciphertext=ciphertext) == plaintext


def test_aes_gcm_decrypt_does_not_return_plaintext_for_tampered_ciphertext():
    key = bytes(range(32))
    nonce = bytes(range(12))
    ciphertext = bytearray(AESGCM(key).encrypt(nonce, b"plaintext", None))
    ciphertext[-1] ^= 0x01
    with pytest.raises(Exception):
        aes_gcm_decrypt(key=key, nonce=nonce, ciphertext=bytes(ciphertext))
