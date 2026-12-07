"""Offline scaffold for inspecting the structure of Brave URL-cloak tokens.

This package deliberately performs no network I/O and does not claim to produce
an uncloaked URL.  It only extracts a token from a local string, parses its
byte layout, checks its age, verifies an Ed25519 signature with a caller
supplied key, and exposes an unimplemented POPRF adapter shape.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = [
    "CloakError",
    "MalformedTokenError",
    "UnsupportedVersionError",
    "StaleTokenError",
    "InvalidSignatureError",
    "CloakToken",
    "DerivationInputs",
    "PoprfRequest",
    "PoprfResponse",
    "extract_token",
    "parse_token",
    "verify_signature",
    "validate_token",
    "request_derivation_inputs",
    "poprf_evaluate",
    "aes_gcm_decrypt",
]

DOMAIN_PREFIX = b"urlcloak-ct-v1"
MIN_DECODED_BYTES = 108
DEFAULT_MAX_AGE_SECONDS = 604800
_SID_CHARS = 40
_SIGNATURE_LEN = 64
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]*\Z")


class CloakError(Exception):
    """Base class for typed failures raised after a token string exists."""


class MalformedTokenError(CloakError):
    """The token is not valid base64url or its byte layout is malformed."""


class UnsupportedVersionError(CloakError):
    """The token version is not supported."""


class StaleTokenError(CloakError):
    """The token's issue time is older than the allowed age."""


class InvalidSignatureError(CloakError):
    """Ed25519 verification failed for any reason."""


@dataclass(frozen=True)
class CloakToken:
    raw: bytes
    marker: int
    nonce1: bytes
    iat: int
    version: int
    sid: str
    flags: int
    index: int
    https: bool
    gcm_nonce: bytes
    ciphertext: bytes
    signature: bytes
    signed_payload: bytes


@dataclass(frozen=True)
class DerivationInputs:
    sid: str
    info: bytes
    index: int


@dataclass(frozen=True)
class PoprfRequest:
    sid: str
    blinded_element: bytes


@dataclass(frozen=True)
class PoprfResponse:
    evaluated_element: bytes
    proof: bytes


def extract_token(url: str) -> str | None:
    """Return only the token part of a local cloak URL, or None if absent.

    Both the raw ``/go/v1/<token>`` and the client ``/go/v1#<token>`` forms
    are recognised.  No clean URL is produced; the result is never the host
    page and never carries an ``http(s)://`` scheme.
    """
    for marker in ("/go/v1/", "/go/v1#"):
        position = url.find(marker)
        if position != -1:
            return url[position + len(marker) :]
    return None


def parse_token(token: str) -> CloakToken:
    """Decode and strictly parse an unpadded base64url cloak token."""
    if not isinstance(token, str) or not _BASE64URL_RE.fullmatch(token):
        raise MalformedTokenError("token is not unpadded base64url")

    padding = "=" * (-len(token) % 4)
    try:
        raw = base64.urlsafe_b64decode(token + padding)
    except (binascii.Error, ValueError) as exc:
        raise MalformedTokenError("token could not be base64url decoded") from exc

    if len(raw) < MIN_DECODED_BYTES:
        raise MalformedTokenError(
            f"decoded token is {len(raw)} bytes; minimum is {MIN_DECODED_BYTES}"
        )

    marker = raw[0]
    if marker != 1:
        raise MalformedTokenError(f"unexpected marker byte: {marker}")

    version = raw[13]
    if version != 1:
        raise UnsupportedVersionError(f"unsupported token version: {version}")

    flags = raw[30]
    if flags & 0x40:
        raise MalformedTokenError("reserved 0x40 flag bit is set")

    return CloakToken(
        raw=raw,
        marker=marker,
        nonce1=raw[1:9],
        iat=int.from_bytes(raw[9:13], "little"),
        version=version,
        sid=token[:_SID_CHARS],
        flags=flags,
        index=flags & 0x3F,
        https=bool(flags & 0x80),
        gcm_nonce=raw[31:43],
        ciphertext=raw[43:-_SIGNATURE_LEN],
        signature=raw[-_SIGNATURE_LEN:],
        signed_payload=raw[:-_SIGNATURE_LEN],
    )


def verify_signature(parsed: CloakToken, *, public_key: bytes) -> None:
    """Verify Ed25519 over ``b"urlcloak-ct-v1" + signed_payload``.

    The key must be supplied by the caller; none is embedded in this package.
    Any failure raises :class:`InvalidSignatureError` (fail closed).
    """
    message = DOMAIN_PREFIX + parsed.signed_payload
    try:
        key = Ed25519PublicKey.from_public_bytes(public_key)
        key.verify(parsed.signature, message)
    except Exception as exc:
        raise InvalidSignatureError("Ed25519 verification failed") from exc


def validate_token(
    parsed: CloakToken, *, now: int, max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS
) -> None:
    """Reject a token whose issue time is older than ``max_age_seconds``.

    Only the seven-day client-side age check is modelled; no server TTL
    semantics are assumed.
    """
    if now - parsed.iat > max_age_seconds:
        raise StaleTokenError(
            f"token age {now - parsed.iat}s exceeds {max_age_seconds}s"
        )


def request_derivation_inputs(*, sid: str, info: bytes, index: int) -> DerivationInputs:
    """Expose only the inputs known without a blinded element.

    No API request is constructed: a request cannot be built without a
    blinded element.
    """
    return DerivationInputs(sid=sid, info=info, index=index)


def poprf_evaluate(request: PoprfRequest) -> PoprfResponse:
    """Adapter shape for the observed single-element POPRF exchange.

    Intentionally unimplemented: no WASM, service, or offline crypto fixture
    is available, so this always raises.
    """
    raise NotImplementedError("POPRF evaluation is not implemented")


def aes_gcm_decrypt(*, key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Pure AES-GCM primitive over a synthetic caller-supplied key.

    No key derivation is performed and no real Brave ciphertext is implied.
    """
    return AESGCM(key).decrypt(nonce, ciphertext, None)
