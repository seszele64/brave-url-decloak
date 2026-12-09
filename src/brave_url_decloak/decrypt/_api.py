"""Full programmatic decryption of Brave URL-cloak tokens.

This is intentionally separate from the offline scaffold in the parent
package: the scaffold stays network-free and never claims to produce a
destination.  Here a token is verified, blinded with Brave's own POPRF WASM,
evaluated by ``/api/urlkey``, finalized, and finally AES-GCM decrypted.

One POST to ``/api/urlkey`` is required per token; no login, cookies, browser,
click, or DOM access is involved.  Requires Node.js >= 18 at runtime for the
bundled ``poprf_bridge.mjs``.
"""

from __future__ import annotations

import base64
import json
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from brave_url_decloak import (
    aes_gcm_decrypt,
    extract_token,
    parse_token,
    verify_signature,
)

__all__ = [
    "DecryptError",
    "NodeBridgeError",
    "PoprfRejectedError",
    "DerivationServiceError",
    "InvalidCloakDataError",
    "decrypt_token",
    "decrypt_url",
]

POPRF_PUBLIC_KEY_B64 = "mn04lZT93y5ZsqTmfOmODZ+gcT6IeP7hg6+Ip1xzZjM="
SIGNATURE_PUBLIC_KEY_B64 = "pNCGDEEBUnclX3jQsfGg+u1MK9sqhXlu/Ib3pdaI4t8="
URLKEY_ENDPOINT = "https://search.brave.com/api/urlkey"
DEFAULT_TIMEOUT = 30.0

_ASSET_DIR = Path(__file__).resolve().parent / "_assets"
_BRIDGE = _ASSET_DIR / "poprf_bridge.mjs"

HttpPost = Callable[[str, dict, float], dict]
Bridge = Callable[[dict], dict]


class DecryptError(Exception):
    """Base class for all failures after a token string exists."""


class InvalidCloakDataError(DecryptError):
    """No cloak marker, malformed token, or failed authenticity check."""


class NodeBridgeError(DecryptError):
    """The local POPRF bridge could not run or rejected its input."""


class PoprfRejectedError(DecryptError):
    """The finalization/proof step rejected the server response."""


class DerivationServiceError(DecryptError):
    """``/api/urlkey`` failed, returned an error, or returned bad JSON."""


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _bridge_error(result: object) -> str:
    """Extract a safe error message from a bridge response of unknown shape."""
    if isinstance(result, dict):
        return str(result.get("error") or "bridge signalled failure")
    return "bridge returned a non-object response"


def default_bridge(payload: dict, *, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Run the bundled Node bridge with one JSON request on stdin."""
    try:
        proc = subprocess.run(
            ["node", str(_BRIDGE)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NodeBridgeError(f"could not run Node POPRF bridge: {exc}") from exc
    try:
        result = json.loads(proc.stdout)
    except (ValueError, TypeError) as exc:
        raise NodeBridgeError(
            f"POPRF bridge returned invalid JSON (rc={proc.returncode}): "
            f"{proc.stderr.strip()[:300] or proc.stdout.strip()[:300]}"
        ) from exc
    if not isinstance(result, dict):
        raise NodeBridgeError("POPRF bridge returned a non-object response")
    if proc.returncode != 0 or not result.get("ok"):
        raise NodeBridgeError(str(result.get("error") or proc.stderr.strip()[:300]))
    return result


def default_http_post(url: str, payload: dict, timeout: float) -> dict:
    """POST one derivation request with the stdlib and decode the JSON body."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        raise DerivationServiceError(f"HTTP {exc.code} from /api/urlkey") from exc
    except urllib.error.URLError as exc:
        raise DerivationServiceError(f"network failure calling /api/urlkey: {exc}") from exc
    except OSError as exc:
        # socket.timeout / TimeoutError and SSL errors are not URLError subclasses.
        raise DerivationServiceError(f"network failure calling /api/urlkey: {exc}") from exc
    try:
        result = json.loads(body)
    except ValueError as exc:
        raise DerivationServiceError("/api/urlkey returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise DerivationServiceError("/api/urlkey returned a non-object response")
    return result


_ORIGINAL_DEFAULT_HTTP_POST = default_http_post   # identity anchor for the override check


def _default_http_post(url: str, payload: dict, timeout: float) -> dict:
    current = default_http_post                   # module-global lookup at CALL time
    if current is not _ORIGINAL_DEFAULT_HTTP_POST:
        return current(url, payload, timeout)     # name-level override wins; no pool import
    from . import _http_pool                      # lazy import; only on the real default path
    return _http_pool.post(url, payload, timeout)


def _default_bridge_call(timeout: float) -> Bridge:
    """Return the one-argument bridge callable for the default decrypt path."""
    from . import _api_runtime

    # Fall back when either pipe select or fork hooks are unavailable. The
    # fork-hook seam remains the primary capability signal (tests patch it).
    if _api_runtime._register_at_fork is None or not _api_runtime._pipe_select_available:
        return lambda payload: default_bridge(payload, timeout=timeout)
    bridge = _api_runtime.get_default_bridge()
    return lambda payload: bridge(payload, timeout=timeout)


def decrypt_token(
    token: str,
    *,
    http_post: HttpPost | None = None,
    bridge: Bridge | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> str:
    """Derive the destination URL for one cloak token.

    ``http_post`` and ``bridge`` are injection seams for tests; production
    uses the bundled Node WASM bridge and a stdlib POST to Brave's endpoint.
    """
    post = http_post or _default_http_post
    run_bridge = bridge or (lambda payload: _default_bridge_call(timeout)(payload))

    try:
        parsed = parse_token(token)
    except Exception as exc:
        raise InvalidCloakDataError(str(exc)) from exc

    try:
        signature_key = _b64d(SIGNATURE_PUBLIC_KEY_B64)
        verify_signature(parsed, public_key=signature_key)
    except Exception as exc:
        raise InvalidCloakDataError(f"token authenticity check failed: {exc}") from exc

    sid = token[:40]
    info = json.dumps({"d": "urlkey", "sid": sid}, separators=(",", ":")).encode("utf-8")
    input_bytes = str(parsed.index).encode("utf-8")
    info_b64 = _b64e(info)
    inputs_b64 = [_b64e(input_bytes)]

    blinded = run_bridge({
        "op": "blind",
        "publicKeyB64": POPRF_PUBLIC_KEY_B64,
        "inputsB64": inputs_b64,
        "infoB64": info_b64,
    })
    # Fail closed even for injected bridges: a caller-supplied bridge must not
    # be able to emit a destination while signalling failure.
    if not isinstance(blinded, dict) or not blinded.get("ok"):
        raise NodeBridgeError(f"blind step failed: {_bridge_error(blinded)}")
    blinded_messages = blinded.get("blindedMessages")
    states = blinded.get("states")
    if not isinstance(blinded_messages, list) or not isinstance(states, list) \
            or not blinded_messages or not states:
        raise NodeBridgeError("blind step returned no states or blinded messages")

    response = post(
        URLKEY_ENDPOINT,
        {"sid": sid, "blinded_element": blinded_messages[0]},
        timeout,
    )
    evaluated = response.get("evaluated_element")
    proof = response.get("proof")
    if not isinstance(evaluated, str) or not isinstance(proof, str):
        raise DerivationServiceError("/api/urlkey response is missing a base64 field")

    finalized = run_bridge({
        "op": "finalize",
        "publicKeyB64": POPRF_PUBLIC_KEY_B64,
        "inputsB64": inputs_b64,
        "statesB64": states,
        "blindedsB64": blinded_messages,
        "evaluatedsB64": [evaluated],
        "proofB64": proof,
        "infoB64": info_b64,
    })
    if not isinstance(finalized, dict) or not finalized.get("ok"):
        raise PoprfRejectedError(f"POPRF finalize failed: {_bridge_error(finalized)}")
    outputs = finalized.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        raise PoprfRejectedError("POPRF finalize returned no output")
    try:
        derived = _b64d(outputs[0])
    except Exception as exc:
        raise PoprfRejectedError("POPRF output is not valid base64") from exc
    if len(derived) < 32:
        raise PoprfRejectedError(f"POPRF output is {len(derived)} bytes; need at least 32")

    try:
        plaintext = aes_gcm_decrypt(
            key=derived[:32],
            nonce=parsed.gcm_nonce,
            ciphertext=parsed.ciphertext,
        ).decode("utf-8")
    except Exception as exc:
        raise InvalidCloakDataError(f"AES-GCM decryption failed: {exc}") from exc

    scheme = "https" if parsed.https else "http"
    return f"{scheme}://{plaintext}"


def decrypt_url(url: str, **kwargs) -> str:
    """Extract the token from a cloak URL (or accept a bare token) and decrypt."""
    token = extract_token(url)
    if token is None or not token:
        if "/" not in url and "#" not in url:
            # A bare token; decrypt_token performs full structural validation.
            token = url
        else:
            raise InvalidCloakDataError("no cloak token found in the supplied URL")
    return decrypt_token(token, **kwargs)
