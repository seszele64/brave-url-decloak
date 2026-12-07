import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from brave_url_decloak import InvalidSignatureError, parse_token, verify_signature
from helpers import DOMAIN_PREFIX, build_raw_token, encode_token


def _key_pair():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, public


def _signed_raw(private_key, *, message=None, signature=None):
    base = build_raw_token(iat=12345, flags=0x85, ciphertext=b"\x01\x02\x03")
    payload = base[:-64]
    message = DOMAIN_PREFIX + payload if message is None else message
    sig = private_key.sign(message) if signature is None else signature
    return payload + sig


def test_verify_signature_accepts_matching_caller_supplied_key():
    private, public = _key_pair()
    parsed = parse_token(encode_token(_signed_raw(private)))
    assert verify_signature(parsed, public_key=public) is None


def test_verify_signature_rejects_wrong_caller_supplied_key():
    private, _ = _key_pair()
    _, other_public = _key_pair()
    parsed = parse_token(encode_token(_signed_raw(private)))
    with pytest.raises(InvalidSignatureError):
        verify_signature(parsed, public_key=other_public)


def test_verify_signature_rejects_tampered_signed_payload():
    private, public = _key_pair()
    raw = bytearray(_signed_raw(private))
    raw[45] ^= 0x01
    tampered = parse_token(encode_token(bytes(raw)))
    with pytest.raises(InvalidSignatureError):
        verify_signature(tampered, public_key=public)


def test_verify_signature_rejects_tampered_signature():
    private, public = _key_pair()
    raw = bytearray(_signed_raw(private))
    raw[-1] ^= 0x01
    tampered = parse_token(encode_token(bytes(raw)))
    with pytest.raises(InvalidSignatureError):
        verify_signature(tampered, public_key=public)


def test_verify_signature_requires_urlcloak_ct_v1_domain_prefix():
    private, public = _key_pair()
    base = build_raw_token(iat=12345, flags=0x85, ciphertext=b"\x01\x02\x03")
    payload = base[:-64]
    signature_without_prefix = private.sign(payload)
    parsed = parse_token(encode_token(payload + signature_without_prefix))
    with pytest.raises(InvalidSignatureError):
        verify_signature(parsed, public_key=public)
