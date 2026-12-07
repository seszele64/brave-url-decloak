"""Independent byte-level builders for synthetic cloaked tokens.

These construct *input* bytes from the layout stated in CONTRACT.md. They never
call the code under test to produce an expected value.
"""

import base64

MIN_DECODED_BYTES = 108
SIGNATURE_LEN = 64
DOMAIN_PREFIX = b"urlcloak-ct-v1"
SEVEN_DAYS = 604800


def build_raw_token(
    *,
    marker=1,
    nonce1=None,
    iat=0,
    version=1,
    middle=None,
    flags=0x00,
    gcm_nonce=None,
    ciphertext=b"\xab",
    signature=None,
):
    """Return raw token bytes laid out exactly as CONTRACT.md describes."""
    if nonce1 is None:
        nonce1 = bytes(range(1, 9))
    if middle is None:
        middle = b"\xaa" * 16
    if gcm_nonce is None:
        gcm_nonce = bytes(range(0x10, 0x1C))
    if signature is None:
        signature = b"\xcd" * SIGNATURE_LEN
    return (
        bytes([marker])
        + nonce1
        + iat.to_bytes(4, "little")
        + bytes([version])
        + middle
        + bytes([flags])
        + gcm_nonce
        + ciphertext
        + signature
    )


def encode_token(raw):
    """Unpadded base64url, as the contract requires."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
