# Contract: Brave URL-cloak decoder scaffold (local, pre-implementation)

Context: standalone Python 3 package under `/home/tr1x/programming/brave-url-decloak`
(hyphenated lowercase directory; `README` + `pyproject` + `src` + `tests`). `cryptography`
49.0.0 is available; `pytest` is the expected convention but its exact invocation is not yet
verified. This is a scaffold for investigation, not a production decoder.

## Promise
A caller can extract a cloaked URL's token from a local string, or learn that no cloak marker
is present, and parse, validate, and Ed25519-verify an extracted token's structure offline
with typed failures — without any network call or claim of end-to-end decryption.

## Interface
The only boundary tests may touch. Public source lives at `src/brave_url_decloak/`.

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class CloakToken:
    raw: bytes            # full decoded token bytes
    marker: int           # byte 0; must be 1
    nonce1: bytes         # bytes 1..8
    iat: int              # bytes 9..12, uint32 little-endian
    version: int          # byte 13; only 1 is supported
    sid: str              # first 40 base64url chars of the token (bytes 0..29 decoded)
    flags: int            # byte 30
    index: int            # flags & 0x3F (low 6 bits)
    https: bool           # bool(flags & 0x80)
    gcm_nonce: bytes      # bytes 31..42 (12 bytes)
    ciphertext: bytes     # bytes 43..-64
    signature: bytes      # trailing 64 bytes
    signed_payload: bytes # all bytes before the trailing 64 (raw[:-64])

@dataclass(frozen=True)
class DerivationInputs:
    sid: str
    info: bytes
    index: int            # decimal index

@dataclass(frozen=True)
class PoprfRequest:
    sid: str
    blinded_element: bytes

@dataclass(frozen=True)
class PoprfResponse:
    evaluated_element: bytes
    proof: bytes

def extract_token(url: str) -> str | None: ...
def parse_token(token: str) -> CloakToken: ...
def verify_signature(parsed: CloakToken, *, public_key: bytes) -> None: ...
def validate_token(parsed: CloakToken, *, now: int, max_age_seconds: int = 604800) -> None: ...
def request_derivation_inputs(*, sid: str, info: bytes, index: int) -> DerivationInputs: ...
def poprf_evaluate(request: PoprfRequest) -> PoprfResponse: ...  # raises NotImplementedError

# Optional, only because the key is a synthetic caller-supplied input; no derivation:
def aes_gcm_decrypt(*, key: bytes, nonce: bytes, ciphertext: bytes) -> bytes: ...
```

`public_key` is a required caller parameter (published values exist in prior reports but are
not inlined here). `validate_token` covers structural/age semantics; `verify_signature` is a
separate boundary. Calling both, with no silent fallback, is what "fail closed" means here.

## Behaviours
1. `extract_token` accepts the raw form `/go/v1/<token>` and the client form `/go/v1#<token>`;
   it returns the token string only, or `None` when neither cloak marker is present. The live
   result `url` stays cloaked — no clean URL is produced and no result URL is rewritten.
2. Tokens are base64url, unpadded. Decoding rejects `=` padding and non-base64url characters.
3. `parse_token` enforces a minimum decoded length of **108 bytes** (Brave's parser rejects
   decoded length `<= 107`). The number 123 is not used as a minimum.
4. Field layout is parsed strictly: byte 0 marker must be 1; bytes 1..8 are `nonce1`; bytes
   9..12 are `iat` as uint32 little-endian; byte 13 is `version` (only v1 supported); `sid`
   is the first 40 base64url characters (decoded bytes 0..29).
5. Byte 30 is `flags`: if bit `0x40` is set the token is rejected; `index` is the low 6 bits;
   `https` is bit `0x80`. Bytes 31..42 are the 12-byte GCM nonce; bytes 43..-64 are
   ciphertext; the trailing 64 bytes are the Ed25519 signature; `signed_payload` is every
   byte before that trailing 64.
6. `verify_signature` uses Ed25519 over the message `b"urlcloak-ct-v1" + signed_payload` with
   the caller-supplied key. A matching key verifies; any tampering with payload or signature
   raises. No key is embedded in the package.
7. `validate_token` checks age from `iat` against caller-supplied `now` with a default of
   604800 seconds (7 days), matching the Brave client constant. Server TTL enforcement is
   unknown and is not asserted anywhere in this contract.
8. `poprf_evaluate` is defined with the observed one-element request shape `{sid,
   blinded_element}` and response shape `{evaluated_element, proof}` but always raises
   `NotImplementedError`. No WASM is captured, no blinded element is synthesized, and there
   is no offline crypto fixture.
9. `request_derivation_inputs` exposes only `info` and the decimal `index` alongside `sid`.
   It does not construct an API request and does not claim to: no request can be built
   without a blinded element.
10. The optional `aes_gcm_decrypt` is a pure primitive over a synthetic 32-byte key supplied
    by the caller, with no key derivation. It does not claim that decryption of real Brave
    ciphertext is functional, because no key-derivation path is available.
11. Every failure downstream of extraction is a typed exception and those functions fail
    closed: no `None`, empty result, or best-effort fallback is returned for malformed,
    unsupported, stale, or unverifiable input. The sole `None` is `extract_token` reporting
    an absent cloak marker; once a token string exists, parsing, validation, and verification
    never return `None`.

## Examples (input → expected)
| input | expected |
|---|---|
| `https://search.brave.com/go/v1/<b64url-token>` | token string `<b64url-token>` |
| `https://search.brave.com/go/v1#<b64url-token>` | token string `<b64url-token>` |
| URL with no `/go/v1` segment | `None` |
| base64url token containing `=` padding | `MalformedTokenError` |
| decoded token of 107 bytes | `MalformedTokenError` (below 108-byte minimum) |
| decoded token with byte 0 other than 1 | `MalformedTokenError` (marker) |
| decoded token with byte 13 other than 1 | `UnsupportedVersionError` |
| decoded token with `flags == 0x40` | `MalformedTokenError` |
| decoded token with `flags == 0x85` | `index == 5`, `https is True` |
| `iat` with `now - iat > 604800` | `StaleTokenError` |
| signature over `b"urlcloak-ct-v1" + signed_payload` with matching key | verifies (`None`); one flipped bit → `InvalidSignatureError` |
| `poprf_evaluate(PoprfRequest(sid=..., blinded_element=b"..."))` | `NotImplementedError` |
| `aes_gcm_decrypt` with a synthetic key, nonce, and ciphertext from a locally generated vector | that vector's plaintext; **not** a real Brave payload |

## Errors
An absent cloak marker is not an error: `extract_token` returns `None` (see Behaviours 1 and
11). There is no `TokenNotFoundError`.
- `MalformedTokenError` — bad base64url/padding, decoded length `<= 107`, marker not 1,
  `0x40` flag bit set, or any field slice that cannot be read.
- `UnsupportedVersionError` — version byte is not 1.
- `StaleTokenError` — `now - iat` exceeds the 7-day client-side age constant.
- `InvalidSignatureError` — Ed25519 verification fails for any reason.
- `NotImplementedError` — the POPRF adapter is intentionally unimplemented.

## Out of scope
- No online calls: no POPRF service, no Brave endpoints, no network client of any kind.
- No SearXNG patch or integration.
- No full decloak: no production of a clean/uncloaked URL; the live result `url` remains
  cloaked by design.
- No AES key derivation from POPRF output and no claim that end-to-end decryption works;
  the AES helper is a pure primitive with a synthetic key only.
- No WASM capture, no offline crypto fixture, no real captured token fixture, and no
  inlining of published key values (the verifier takes `public_key` from the caller).
- No server TTL semantics: only the 7-day client-side age check is specified; server-side
  enforcement is unknown and is not guessed.
- No blinded-element synthesis and no API request builder — a request cannot be claimed
  without a blinded element.
- No exact pytest command is committed; only the `pytest` convention is assumed until
  verified.
