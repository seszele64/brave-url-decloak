"""Offline tests for the full decryptor: no Node, no network, no real tokens."""

from __future__ import annotations

import base64
import json
import socket

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from brave_url_decloak import decrypt as decrypt_pkg
from brave_url_decloak.decrypt import (
    DerivationServiceError,
    InvalidCloakDataError,
    NodeBridgeError,
    PoprfRejectedError,
    decrypt_token,
    decrypt_url,
)
from brave_url_decloak.decrypt import cli as decrypt_cli

DOMAIN = b"urlcloak-ct-v1"
KEY = bytes(range(32))


def make_token(*, plaintext: bytes = b"example.com/path", https: bool = True, index: int = 3):
    """Build a valid signed cloak token with a locally generated signing key."""
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    iv = bytes(range(12, 24))
    ciphertext = AESGCM(KEY).encrypt(iv, plaintext, None)
    flags = (0x80 if https else 0) | (index & 0x3F)
    raw = (
        bytes([1])
        + b"N" * 8
        + (1700000000).to_bytes(4, "little")
        + bytes([1])
        + b"R" * 16
        + bytes([flags])
        + iv
        + ciphertext
    )
    signature = private.sign(DOMAIN + raw)
    raw += signature
    token = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return token, base64.b64encode(public_raw).decode("ascii")


def fake_bridge(payload: dict, *, output: bytes | None = None) -> dict:
    out = output if output is not None else KEY + b"\xbb" * 32
    if payload["op"] == "blind":
        return {"ok": True, "states": ["c3RhdGU="], "blindedMessages": ["YmxpbmRlZA=="]}
    return {"ok": True, "outputs": [base64.b64encode(out).decode("ascii")]}


def fake_post(url: str, payload: dict, timeout: float) -> dict:
    return {"evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y="}


@pytest.fixture
def signed_token(monkeypatch):
    token, public_b64 = make_token()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    return token


# ---------- happy path / protocol contract ----------

def test_decrypt_token_returns_expected_url(signed_token):
    result = decrypt_token(
        signed_token,
        bridge=fake_bridge,
        http_post=fake_post,
    )
    assert result == "https://example.com/path"


def test_decrypt_url_accepts_cloak_url_form(signed_token):
    url = f"https://search.brave.com/go/v1#{signed_token}"
    assert decrypt_url(url, bridge=fake_bridge, http_post=fake_post) == "https://example.com/path"


def test_decrypt_url_accepts_bare_token(signed_token):
    assert decrypt_url(signed_token, bridge=fake_bridge, http_post=fake_post) == "https://example.com/path"


def test_decrypt_url_rejects_url_without_cloak_marker():
    with pytest.raises(InvalidCloakDataError):
        decrypt_url("https://example.org/plain", bridge=fake_bridge, http_post=fake_post)


@pytest.mark.parametrize("url", [
    "https://search.brave.com/go/v1#",
    "https://search.brave.com/go/v1/",
])
def test_decrypt_url_rejects_marker_without_token(url):
    with pytest.raises(InvalidCloakDataError):
        decrypt_url(url, bridge=fake_bridge, http_post=fake_post)


def test_bridge_and_post_seams_are_called_once_each(signed_token):
    calls = {"blind": 0, "finalize": 0, "post": 0}

    def bridge(payload):
        calls[payload["op"]] += 1
        return fake_bridge(payload)

    def post(url, payload, timeout):
        calls["post"] += 1
        assert payload == {"sid": signed_token[:40], "blinded_element": "YmxpbmRlZA=="}
        return fake_post(url, payload, timeout)

    decrypt_token(signed_token, bridge=bridge, http_post=post)
    assert calls == {"blind": 1, "finalize": 1, "post": 1}


def test_info_and_input_are_contract_exact(signed_token):
    seen = []

    def bridge(payload):
        seen.append(payload)
        return fake_bridge(payload)

    decrypt_token(signed_token, bridge=bridge, http_post=fake_post)
    assert seen[0]["infoB64"] == base64.b64encode(
        json.dumps({"d": "urlkey", "sid": signed_token[:40]}, separators=(",", ":")).encode()
    ).decode()
    assert seen[0]["inputsB64"] == [base64.b64encode(b"3").decode()]


def test_non_default_index_is_used_as_poprf_input(monkeypatch):
    token, public_b64 = make_token(index=5)
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    seen = []

    def bridge(payload):
        seen.append(payload)
        return fake_bridge(payload)

    decrypt_token(token, bridge=bridge, http_post=fake_post)
    assert seen[0]["inputsB64"] == [base64.b64encode(b"5").decode()]


def test_http_scheme_is_preserved(monkeypatch):
    token, public_b64 = make_token(plaintext=b"example.org/page", https=False, index=1)
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    assert decrypt_token(token, bridge=fake_bridge, http_post=fake_post) == "http://example.org/page"


def test_timeout_is_forwarded_to_default_bridge(signed_token, monkeypatch):
    """Both hops carry the caller's timeout: selection and the bridge op call.

    The selector receives ``timeout`` via ``_default_bridge_call``; the chosen
    callable then invokes the real default bridge object obtained through the
    contract-listed ``_api_runtime.get_default_bridge()`` seam.  Observing that
    object's ``__call__(payload, *, timeout)`` kills an implementation that
    selects correctly but hardcodes the per-op timeout.
    """
    from brave_url_decloak.decrypt import _api_runtime as runtime

    class LocalProcess:
        def __init__(self):
            self.written = []

        def write_line(self, data):
            self.written.append(bytes(data))

        def read_line(self, timeout):
            return json.dumps(fake_bridge(json.loads(self.written[-1]))).encode() + b"\n"

        def close(self):
            pass

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            pass

    selection_timeouts = []
    op_timeouts = []

    runtime.shutdown()
    monkeypatch.setattr(runtime, "_new_process", lambda path: LocalProcess())
    real_bridge = runtime.get_default_bridge()

    class BridgeSpy:
        def __init__(self, bridge):
            self._bridge = bridge

        def __call__(self, payload, *, timeout):
            op_timeouts.append((payload["op"], timeout))
            return self._bridge(payload, timeout=timeout)

        def close(self):
            return self._bridge.close()

        def reset_after_fork(self):
            return self._bridge.reset_after_fork()

    monkeypatch.setattr(runtime, "get_default_bridge", lambda: BridgeSpy(real_bridge))

    real_factory = decrypt_pkg._api._default_bridge_call

    def default_bridge_call(timeout):
        selection_timeouts.append(timeout)
        return real_factory(timeout)

    monkeypatch.setattr(decrypt_pkg._api, "_default_bridge_call", default_bridge_call)
    decrypt_token(signed_token, http_post=fake_post, timeout=7)
    runtime.shutdown()

    assert selection_timeouts == [7, 7]
    assert op_timeouts == [("blind", 7), ("finalize", 7)]


# ---------- fail-closed behavior ----------

def test_bad_signature_fails_closed(signed_token, monkeypatch):
    monkeypatch.setattr(
        decrypt_pkg._api,
        "SIGNATURE_PUBLIC_KEY_B64",
        base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )).decode(),
    )
    with pytest.raises(InvalidCloakDataError):
        decrypt_token(signed_token, bridge=fake_bridge, http_post=fake_post)


def test_blind_ok_false_fails_closed_even_with_valid_fields(signed_token):
    def bridge(payload):
        if payload["op"] == "blind":
            return {
                "ok": False,
                "error": "blind rejected",
                "states": ["c3RhdGU="],
                "blindedMessages": ["YmxpbmRlZA=="],
            }
        return fake_bridge(payload)

    with pytest.raises(NodeBridgeError, match="blind rejected"):
        decrypt_token(signed_token, bridge=bridge, http_post=fake_post)


def test_finalize_ok_false_fails_closed_even_with_valid_output(signed_token):
    def bridge(payload):
        if payload["op"] == "finalize":
            return {"ok": False, "error": "proof rejected", "outputs": fake_bridge(payload)["outputs"]}
        return fake_bridge(payload)

    with pytest.raises(PoprfRejectedError, match="proof rejected"):
        decrypt_token(signed_token, bridge=bridge, http_post=fake_post)


@pytest.mark.parametrize("blind_reply", [
    {"ok": True, "states": "not-a-list", "blindedMessages": ["YmxpbmRlZA=="]},
    {"ok": True, "states": ["c3RhdGU="], "blindedMessages": "not-a-list"},
    {"ok": True, "states": [], "blindedMessages": ["YmxpbmRlZA=="]},
    {"ok": True},
])
def test_malformed_blind_reply_is_rejected(signed_token, blind_reply):
    with pytest.raises(NodeBridgeError):
        decrypt_token(
            signed_token,
            bridge=lambda payload: blind_reply if payload["op"] == "blind" else fake_bridge(payload),
            http_post=fake_post,
        )


@pytest.mark.parametrize("reply", [
    {"ok": True},
    {"ok": True, "outputs": "not-a-list"},
    {"ok": True, "outputs": []},
])
def test_malformed_finalize_reply_is_rejected(signed_token, reply):
    with pytest.raises(PoprfRejectedError):
        decrypt_token(
            signed_token,
            bridge=lambda payload: reply if payload["op"] == "finalize" else fake_bridge(payload),
            http_post=fake_post,
        )


def test_short_poprf_output_is_rejected(signed_token):
    short = base64.b64encode(b"\x01" * 31).decode()
    with pytest.raises(PoprfRejectedError):
        decrypt_token(
            signed_token,
            bridge=lambda payload: {"ok": True, "outputs": [short]} if payload["op"] == "finalize" else fake_bridge(payload),
            http_post=fake_post,
        )


@pytest.mark.parametrize("reply", [
    {},
    {"evaluated_element": "ZXZhbHVhdGVk"},
    {"proof": "cHJvb2Y="},
    {"evaluated_element": 1, "proof": "cHJvb2Y="},
    {"evaluated_element": "ZXZhbHVhdGVk", "proof": None},
])
def test_invalid_derivation_response_is_rejected(signed_token, reply):
    with pytest.raises(DerivationServiceError):
        decrypt_token(signed_token, bridge=fake_bridge, http_post=lambda url, payload, timeout: reply)


# ---------- default HTTP transport ----------

class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


def test_default_http_post_parses_json_body(monkeypatch):
    monkeypatch.setattr(
        decrypt_pkg._api.urllib.request, "urlopen",
        lambda req, timeout: _FakeResponse(b'{"evaluated_element":"e","proof":"p"}'),
    )
    assert decrypt_pkg._api.default_http_post("https://x", {}, 1) == {
        "evaluated_element": "e", "proof": "p",
    }


def test_default_http_post_maps_http_error(monkeypatch):
    http_error = decrypt_pkg._api.urllib.error.HTTPError

    def boom(req, timeout):
        raise http_error(req.full_url, 503, "unavailable", {}, None)

    monkeypatch.setattr(decrypt_pkg._api.urllib.request, "urlopen", boom)
    with pytest.raises(DerivationServiceError, match="HTTP 503"):
        decrypt_pkg._api.default_http_post("https://x", {}, 1)


def test_default_http_post_maps_timeout(monkeypatch):
    def boom(req, timeout):
        raise socket.timeout("timed out")

    monkeypatch.setattr(decrypt_pkg._api.urllib.request, "urlopen", boom)
    with pytest.raises(DerivationServiceError, match="network failure"):
        decrypt_pkg._api.default_http_post("https://x", {}, 1)


def test_default_http_post_rejects_non_object_json(monkeypatch):
    monkeypatch.setattr(
        decrypt_pkg._api.urllib.request, "urlopen",
        lambda req, timeout: _FakeResponse(b"[1,2,3]"),
    )
    with pytest.raises(DerivationServiceError, match="non-object"):
        decrypt_pkg._api.default_http_post("https://x", {}, 1)


# ---------- CLI ----------

def test_cli_prints_one_line_per_item(monkeypatch, capsys):
    monkeypatch.setattr(decrypt_cli, "decrypt_token", lambda item: f"https://r{item}.example")
    monkeypatch.setattr(decrypt_cli, "decrypt_url", lambda item: f"https://u{item}.example")
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: item.startswith("tok"))
    assert decrypt_cli.main(["tok1", "https://search.brave.com/go/v1#x"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "1. https://rtok1.example",
        "2. https://uhttps://search.brave.com/go/v1#x.example",
    ]


def test_cli_reports_failure_and_exit_1(monkeypatch, capsys):
    def boom(item):
        raise InvalidCloakDataError("no cloak token found in the supplied URL")

    monkeypatch.setattr(decrypt_cli, "decrypt_token", boom)
    monkeypatch.setattr(decrypt_cli, "decrypt_url", boom)
    assert decrypt_cli.main(["https://example.org/plain"]) == 1
    assert "1. error: no cloak token found" in capsys.readouterr().err


def test_cli_mixed_success_and_failure(monkeypatch, capsys):
    def maybe(item):
        if item == "bad":
            raise InvalidCloakDataError("bad token")
        return f"https://{item}.example"

    monkeypatch.setattr(decrypt_cli, "decrypt_token", maybe)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)
    assert decrypt_cli.main(["good", "bad"]) == 1
    captured = capsys.readouterr()
    assert captured.out.splitlines() == ["1. https://good.example"]
    assert "2. error: bad token" in captured.err


@pytest.mark.parametrize("args,code,stream", [
    (["-h"], 0, "out"),
    (["--help"], 0, "out"),
    ([], 2, "err"),
])
def test_cli_help_and_no_args_exit_codes(capsys, args, code, stream):
    assert decrypt_cli.main(args) == code
    captured = capsys.readouterr()
    assert "usage: brave-decrypt" in getattr(captured, stream)


@pytest.mark.parametrize("value,expected_bare", [
    ("tok_abc-123", True),
    ("tok=abc", True),
    ("https://search.brave.com/go/v1#tok", False),
    ("https://search.brave.com/go/v1/tok", False),
])
def test_cli_bare_token_classification(value, expected_bare):
    assert decrypt_cli._is_bare_token(value) is expected_bare
