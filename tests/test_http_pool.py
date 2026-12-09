"""Executable specification for tasks/http-pool/CONTRACT.md (behaviours 13-25).

Authored from the contract alone; no file under ``src/`` was opened.  Every
observation goes through the contract's exhaustive seam list: the private pool
module and its named attributes, ``_api._default_http_post``,
``_api.default_http_post``, ``os.register_at_fork`` + ``importlib.reload``,
``atexit.register``, ``sys.modules`` and the Feature 1 seams.  Network, Node and
real HTTPS connections are impossible here: ``subprocess.Popen`` and
``urllib.request.urlopen`` are fenced by autouse fixtures and every connection
is returned by a fake ``_http_pool._new_connection``.

Deadline assertions use a stepping fake clock plus fake hooks; concurrency is
proved with ``threading.Barrier`` / ``threading.Event``, never with a wall-clock
threshold.
"""

from __future__ import annotations

import atexit
import base64
import http.client
import importlib
import inspect
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from brave_url_decloak import decrypt as decrypt_pkg
from brave_url_decloak.decrypt import (
    DecryptOutcome,
    DerivationServiceError,
    NodeBridgeError,
    decrypt_token,
    decrypt_url,
)
from brave_url_decloak.decrypt import cli as decrypt_cli

HTTP_POOL = "brave_url_decloak.decrypt._http_pool"
DOMAIN = b"urlcloak-ct-v1"
KEY = bytes(range(32))
URL = "https://example.com/path"
URLKEY_URL = "https://search.brave.com/api/urlkey"
POOL_KEY = ("https", "search.brave.com", 443)
DERIVATION_REPLY = {"evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y="}
DEFAULT_TIMEOUT = 30.0
TIMEOUT_MESSAGE = "network failure calling /api/urlkey: request timed out"
EXPECTED_PUBLIC = {
    "DecryptError", "DerivationServiceError", "InvalidCloakDataError",
    "NodeBridgeError", "PoprfRejectedError", "decrypt_token", "decrypt_url",
    "DecryptOutcome", "decrypt_tokens", "decrypt_urls",
}
DECRYPT_TOKEN_SIGNATURE = (
    "(token: 'str', *, http_post: 'HttpPost | None' = None, "
    "bridge: 'Bridge | None' = None, timeout: 'float' = 30.0) -> 'str'"
)
DECRYPT_URL_SIGNATURE = "(url: 'str', **kwargs) -> 'str'"
_MISSING = object()

# Captured before the autouse Popen fence is installed, so the behaviour-14
# import audit can run a clean *Python* subprocess (never Node, never network).
_REAL_POPEN = subprocess.Popen


def _forbidden(*args, **kwargs):
    raise AssertionError("a forbidden path was taken: " + repr((args, kwargs)))


def _require_selector():
    selector = getattr(decrypt_pkg._api, "_default_http_post", _MISSING)
    if selector is _MISSING:
        pytest.fail("missing internal name _api._default_http_post (contract behaviour 13)")
    return selector


def _reload_api_observing_eager_import():
    """Run the package-level import path once, then restore module identity.

    An eager module-level ``from . import _http_pool`` re-registers the pool in
    ``sys.modules`` during the reload.  Restoring the module dict keeps class
    and function identities (e.g. ``DerivationServiceError``) stable for the
    rest of the suite; only the observable import side effect is retained.
    """
    api = decrypt_pkg._api
    saved = dict(vars(api))
    try:
        importlib.reload(api)
        assert HTTP_POOL not in sys.modules, "an eager import re-registered the pool on reload"
    finally:
        api.__dict__.clear()
        api.__dict__.update(saved)


def _require_batch():
    try:
        return importlib.import_module("brave_url_decloak.decrypt._api_batch")
    except ModuleNotFoundError as exc:
        pytest.fail(f"missing module brave_url_decloak.decrypt._api_batch: {exc}")


def _public_b64(private):
    return base64.b64encode(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode()


def _make_signed_token(private=None, plaintext=b"example.com/path", index=3):
    """Build a valid token locally from the contract's byte layout."""
    private = private if private is not None else Ed25519PrivateKey.generate()
    iv = bytes(range(12, 24))
    raw = (
        bytes([1])
        + b"N" * 8
        + (1700000000).to_bytes(4, "little")
        + bytes([1])
        + b"R" * 16
        + bytes([0x80 | (index & 0x3F)])
        + iv
        + AESGCM(KEY).encrypt(iv, plaintext, None)
    )
    raw += private.sign(DOMAIN + raw)
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _fake_bridge(payload):
    """Injected bridge: two ops per token, no Node process."""
    if payload["op"] == "blind":
        return {"ok": True, "states": ["c3RhdGU="], "blindedMessages": ["YmxpbmRlZA=="]}
    return {"ok": True, "outputs": [base64.b64encode(KEY + b"\xbb" * 32).decode()]}


def _post_payload(token):
    return {"sid": token[:40], "blinded_element": "YmxpbmRlZA=="}


def _post_body(token):
    return json.dumps(_post_payload(token)).encode("utf-8")


class FakeSock:
    """The optional ``sock`` exposed by a fake connection."""

    def __init__(self):
        self.timeouts = []

    def settimeout(self, remaining):
        self.timeouts.append(remaining)


class FakeResponse:
    """Contract fake: status, read(), will_close, getheader()."""

    def __init__(
        self,
        *,
        status=200,
        body=None,
        will_close=False,
        headers=None,
        on_read=None,
        read_error=None,
    ):
        self.status = status
        self._body = body if body is not None else json.dumps(DERIVATION_REPLY).encode()
        self.will_close = will_close
        self._headers = {str(k).lower(): v for k, v in (headers or {}).items()}
        self.on_read = on_read
        self.read_error = read_error
        self.read_count = 0
        self.getheader_calls = []

    def read(self):
        self.read_count += 1
        if self.on_read is not None:
            self.on_read(self)
        if self.read_error is not None:
            raise self.read_error
        return self._body

    def getheader(self, name):
        self.getheader_calls.append(name)
        return self._headers.get(str(name).lower())


class FakeConn:
    """Contract fake: request(method, path, body=..., headers=...), getresponse, close."""

    def __init__(
        self,
        *,
        response=None,
        status=200,
        body=None,
        will_close=False,
        headers=None,
        request_error=None,
        getresponse_error=None,
        on_request=None,
        on_getresponse=None,
    ):
        self.calls = []
        self.request_bodies = []
        self.request_headers = []
        self.getresponse_count = 0
        self.close_count = 0
        self.teardown_calls = []
        self.response_returned = False
        self.sock = FakeSock()
        self._timeout = None
        self.timeout_values = []
        self.response = response if response is not None else FakeResponse(
            status=status, body=body, will_close=will_close, headers=headers,
        )
        self.request_error = request_error
        self.getresponse_error = getresponse_error
        self.on_request = on_request
        self.on_getresponse = on_getresponse

    @property
    def timeout(self):
        return self._timeout

    @timeout.setter
    def timeout(self, value):
        self._timeout = value
        self.timeout_values.append(value)

    def request(self, method, path, body=None, headers=None):
        self.calls.append(("request", method, path, body, dict(headers or {})))
        self.request_bodies.append(body)
        self.request_headers.append(dict(headers or {}))
        if self.on_request is not None:
            self.on_request(self)
        if self.request_error is not None:
            raise self.request_error

    def getresponse(self):
        self.calls.append(("getresponse",))
        self.getresponse_count += 1
        if self.getresponse_error is not None:
            raise self.getresponse_error
        if self.on_getresponse is not None:
            self.on_getresponse(self)
        self.response_returned = True
        return self.response

    def close(self):
        self.close_count += 1
        self.calls.append(("close",))

    def terminate(self):
        self.teardown_calls.append("terminate")

    def kill(self):
        self.teardown_calls.append("kill")

    def wait(self, timeout=None):
        self.teardown_calls.append("wait")


class ConnFactory:
    """Records every ``_new_connection(host, port, timeout)`` call."""

    def __init__(self, conns=None, *, on_create=None):
        self.calls = []
        self.created = []
        self.conns = list(conns or [])
        self.on_create = on_create

    def __call__(self, host, port, timeout):
        self.calls.append((host, port, timeout))
        if self.on_create is not None:
            self.on_create(len(self.calls), timeout)
        conn = self.conns.pop(0) if self.conns else FakeConn()
        self.created.append(conn)
        return conn


class Clock:
    """Stepping fake; ``values`` are consumed first, then ``now``."""

    def __init__(self, now=0.0, values=None):
        self.now = now
        self.values = list(values or [])
        self.calls = []

    def __call__(self):
        value = self.values.pop(0) if self.values else self.now
        self.calls.append(value)
        return value


class ScriptedBridge:
    """Fake Node process for the CLI tests (no real spawn)."""

    def __init__(self, *, read_error=None, reply=None):
        self.written = []
        self.read_error = read_error
        self.reply = reply
        self.teardown_calls = []

    def write_line(self, data):
        self.written.append(bytes(data))

    def read_line(self, timeout):
        if self.read_error is not None:
            raise self.read_error
        if self.reply is not None:
            return self.reply
        return json.dumps(_fake_bridge(json.loads(self.written[-1]))).encode() + b"\n"

    def close(self):
        self.teardown_calls.append("close")

    def terminate(self):
        self.teardown_calls.append("terminate")

    def kill(self):
        self.teardown_calls.append("kill")

    def wait(self, timeout=None):
        self.teardown_calls.append("wait")


def _install_factory(pool, monkeypatch, factory):
    monkeypatch.setattr(pool, "_new_connection", factory)
    return factory


def _entries(pool):
    return list(pool._pool.get(POOL_KEY, ()))


def _spy_checkin(pool, monkeypatch):
    seen = []
    original = pool._checkin

    def spy(key, conn, now):
        seen.append((key, conn, now))
        return original(key, conn, now)

    monkeypatch.setattr(pool, "_checkin", spy)
    return seen


def _concurrent_posts(pool, monkeypatch, n, token, factory=None):
    """Drive n POSTs that all hold a checked-out connection simultaneously.

    A barrier in the first n ``request`` calls holds every thread before any of
    them can check in, so the pool must check out n distinct connections.  The
    gate is removed afterwards: a later sequential POST must be free to reuse a
    retained socket (contract Example row 1).
    """
    factory = factory if factory is not None else ConnFactory()
    barrier = threading.Barrier(n, timeout=10)
    gate_lock = threading.Lock()
    gated = [0]

    def make(host, port, timeout):
        conn = factory(host, port, timeout)
        with gate_lock:
            if gated[0] < n:
                gated[0] += 1
                conn.on_request = lambda fake_conn: barrier.wait()
        return conn

    _install_factory(pool, monkeypatch, make)
    with ThreadPoolExecutor(max_workers=n) as workers:
        futures = [
            workers.submit(decrypt_token, token, bridge=_fake_bridge)
            for _ in range(n)
        ]
        outcomes = [future.result(timeout=10) for future in futures]
    assert outcomes == [URL] * n
    for conn in factory.created:
        conn.on_request = None
    return factory


class _MissingPool:
    """Stand-in so a missing implementation fails inside the test body, not at collection."""

    def __getattr__(self, name):
        pytest.fail(f"missing module {HTTP_POOL}: No module named '{HTTP_POOL}'")

    def __setattr__(self, name, value):
        pytest.fail(f"missing module {HTTP_POOL}: No module named '{HTTP_POOL}'")


# ---------- fixtures ----------


@pytest.fixture(autouse=True)
def _no_real_node(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", _forbidden)


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    """Before Feature 2 the default path reaches urllib; it must never dial out."""
    monkeypatch.setattr(decrypt_pkg._api.urllib.request, "urlopen", _forbidden)


@pytest.fixture
def pool(monkeypatch):
    try:
        module = importlib.import_module(HTTP_POOL)
    except ModuleNotFoundError:
        yield _MissingPool()
        return
    monkeypatch.setattr(module, "_MAX_CONNECTIONS", 8)
    monkeypatch.setattr(module, "_IDLE_TTL", 30.0)
    module.shutdown()
    yield module
    module.shutdown()


@pytest.fixture
def clock(pool, monkeypatch):
    instance = Clock()
    if isinstance(pool, _MissingPool):
        return instance
    monkeypatch.setattr(pool, "clock", instance)
    return instance


@pytest.fixture
def signed_token(monkeypatch):
    signer = Ed25519PrivateKey.generate()
    token = _make_signed_token(signer)
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", _public_b64(signer))
    return token


@pytest.fixture
def tokens_for(monkeypatch):
    def build(n):
        signer = Ed25519PrivateKey.generate()
        monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", _public_b64(signer))
        tokens, urls = [], []
        for index in range(n):
            plaintext = f"example.com/path-{index}".encode()
            tokens.append(_make_signed_token(signer, plaintext, index))
            urls.append("https://" + plaintext.decode())
        return tokens, urls

    return build


# ---------- B13 / B22: selectors, laziness, overrides ----------


def test_default_selector_routes_the_default_call_through_the_pool(
    pool, signed_token, monkeypatch,
):
    selector = _require_selector()
    assert callable(selector)
    assert selector is not decrypt_pkg._api.default_http_post
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert factory.calls[0][:2] == ("search.brave.com", 443)
    assert len(factory.created) == 1
    assert factory.created[0].request_bodies == [_post_body(signed_token)]


def test_injected_http_post_is_called_verbatim_and_never_imports_the_pool(
    signed_token, monkeypatch,
):
    _require_selector()
    monkeypatch.delitem(sys.modules, HTTP_POOL, raising=False)
    # Reload the package-level selector module so an eager module-level import
    # becomes observable; the helper restores _api's object identities.
    _reload_api_observing_eager_import()
    calls = []

    def post(url, payload, timeout):
        calls.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)

    assert decrypt_token(signed_token, bridge=_fake_bridge, http_post=post, timeout=7) == URL
    assert calls == [(URLKEY_URL, _post_payload(signed_token), 7)]
    assert HTTP_POOL not in sys.modules, "the injected path imported the HTTP pool"


def test_name_level_override_wins_then_identity_anchor_restores_the_pool(
    pool, signed_token, monkeypatch,
):
    _require_selector()
    original = decrypt_pkg._api.default_http_post
    monkeypatch.setattr(pool, "_new_connection", _forbidden)
    calls = []

    def override(url, payload, timeout):
        calls.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", override)
    assert decrypt_token(signed_token, bridge=_fake_bridge, timeout=7) == URL
    assert calls == [(URLKEY_URL, _post_payload(signed_token), 7)]

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", original)
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    assert decrypt_token(signed_token, bridge=_fake_bridge, timeout=7) == URL
    assert len(factory.calls) == 1, "restoring the original name did not restore the pool"


def test_injected_post_on_single_and_batch_calls_keeps_original_timeout(
    tokens_for, monkeypatch,
):
    _require_selector()
    monkeypatch.delitem(sys.modules, HTTP_POOL, raising=False)
    # Same reload probe as the single-call test: an eager package-level import
    # would put the pool back in sys.modules before the injected calls run.
    _reload_api_observing_eager_import()
    tokens, urls = tokens_for(2)
    seen = []

    def post(url, payload, timeout):
        seen.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)

    assert decrypt_token(tokens[0], bridge=_fake_bridge, http_post=post, timeout=7) == urls[0]
    outcomes = _require_batch().decrypt_tokens(
        tokens, bridge=_fake_bridge, http_post=post, timeout=7, max_workers=2,
    )
    assert [outcome.value for outcome in outcomes] == urls
    assert [timeout for _, _, timeout in seen] == [7] * 3
    assert {url for url, _, _ in seen} == {URLKEY_URL}
    assert HTTP_POOL not in sys.modules


# ---------- B16: keep-alive headers, body read and the four check-in conditions ----------


def test_two_sequential_posts_reuse_one_connection_with_one_checkin_each(
    pool, signed_token, monkeypatch,
):
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    checkins = _spy_checkin(pool, monkeypatch)

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.calls) == 1, "a second connection was created for a reusable socket"
    conn = factory.created[0]
    assert len(conn.request_bodies) == 2
    assert len(checkins) == 2, "check-in did not happen once per POST"
    assert [entry[0] for entry in checkins] == [POOL_KEY, POOL_KEY]
    assert all(entry[1] is conn for entry in checkins)
    assert conn.response.read_count == 2
    assert conn.close_count == 0
    assert len(_entries(pool)) == 1


def test_request_method_path_headers_and_body_are_exact(pool, signed_token, monkeypatch):
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    conn = factory.created[0]
    assert conn.calls[0] == (
        "request", "POST", "/api/urlkey", _post_body(signed_token),
        {"Content-Type": "application/json"},
    )
    assert list(conn.request_headers[0]) == ["Content-Type"]
    assert "Connection" not in conn.request_headers[0]
    assert conn.response.getheader_calls == ["Connection"]
    assert conn.response.read_count == 1, "the body was not read once and fully"


def test_will_close_true_creates_and_closes_a_connection_per_post(
    pool, signed_token, monkeypatch,
):
    conns = [FakeConn(will_close=True) for _ in range(3)]
    factory = _install_factory(pool, monkeypatch, ConnFactory(conns))

    for _ in range(3):
        assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.calls) == 3
    assert [conn.close_count for conn in conns] == [1, 1, 1]
    assert _entries(pool) == []


@pytest.mark.parametrize("header,retained", [
    ("close", False),
    ("Close", False),
    ("keep-alive, Close", False),
    ("CLOSE", False),
    ("close, keep-alive", False),
    (None, True),
    ("keep-alive", True),
    ("closed", True),
    ("keep-alive, upgrade", True),
])
def test_connection_header_token_controls_checkin(
    header, retained, pool, signed_token, monkeypatch,
):
    conn = FakeConn(headers={"Connection": header} if header is not None else None)
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert conn.response.getheader_calls == ["Connection"]
    assert conn.close_count == (0 if retained else 1)
    assert len(_entries(pool)) == (1 if retained else 0)


def test_pid_change_at_checkin_drops_inherited_connection_without_close_or_retaining(
    pool, signed_token, monkeypatch,
):
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    # PID changes *during* the POST: the connection was created before the flip,
    # so at check-in its creating PID differs from the calling process.  Behaviour
    # 20 drops such an inherited entry silently — no close, no signal, no retain.
    current_pid = [os.getpid()]
    monkeypatch.setattr(pool, "getpid", lambda: current_pid[0])

    def on_request(fake_conn):
        current_pid[0] = 987654

    def make(host, port, timeout):
        conn = factory.conns.pop(0) if factory.conns else FakeConn()
        conn.on_request = on_request
        factory.calls.append((host, port, timeout))
        factory.created.append(conn)
        return conn

    monkeypatch.setattr(pool, "_new_connection", make)

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.created) == 1
    assert factory.created[0].close_count == 0, "an inherited connection was closed"
    assert factory.created[0].teardown_calls == [], "an inherited connection was signalled"
    assert _entries(pool) == []


def test_non_2xx_status_is_not_a_checkin_condition_but_still_raises(
    pool, signed_token, monkeypatch,
):
    conn = FakeConn(status=503)
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value) == "HTTP 503 from /api/urlkey"
    assert len(factory.calls) == 1, "an HTTP error was treated as a stale socket"
    assert conn.response.read_count == 1
    assert conn.close_count == 0
    assert len(_entries(pool)) == 1, "a drained non-2xx connection was not retained"


# ---------- B17 / B18: cap, TTL, fresh connections, no reaper ----------


def test_nine_posts_retain_eight_close_one_and_the_tenth_reuses(
    pool, signed_token, monkeypatch,
):
    # Sequential posts reuse one socket, so the cap can only be reached when
    # nine connections are checked out at once (behaviour 18).
    factory = _concurrent_posts(pool, monkeypatch, 9, signed_token)

    retained = [entry.conn for entry in _entries(pool)]
    assert len(factory.calls) == 9
    assert len(retained) == 8, "the retained-idle cap is not eight"
    assert sum(conn.close_count for conn in factory.created) == 1
    assert len(_entries(pool)) == 8
    before = {id(conn): len(conn.request_bodies) for conn in factory.created}

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.calls) == 9, "the tenth POST created a new connection"
    changed = [
        conn for conn in factory.created
        if len(conn.request_bodies) != before[id(conn)]
    ]
    assert len(changed) == 1 and changed[0] in retained


def test_nine_sequential_reusable_posts_hold_one_connection_and_one_pool_entry(
    pool, signed_token, monkeypatch,
):
    # Behaviour 18's converse: the cap bounds retained idle sockets, not
    # sequential reuse.  No clock advance and will_close=False throughout.
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    for _ in range(9):
        assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.calls) == 1, "sequential POSTs created more than one connection"
    assert len(factory.created) == 1
    assert len(factory.created[0].request_bodies) == 9
    assert factory.created[0].close_count == 0
    assert len(_entries(pool)) == 1 and _entries(pool)[0].conn is factory.created[0]


def test_cap_and_ttl_are_patchable_module_attributes(
    pool, signed_token, monkeypatch, clock,
):
    monkeypatch.setattr(pool, "_MAX_CONNECTIONS", 2)
    monkeypatch.setattr(pool, "_IDLE_TTL", 0.5)
    # Three simultaneous checkouts are needed to exceed the patched cap of 2.
    factory = _concurrent_posts(pool, monkeypatch, 3, signed_token)

    assert len(factory.calls) == 3
    assert len(_entries(pool)) == 2
    assert sum(conn.close_count for conn in factory.created) == 1

    clock.now = 1.0
    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    assert len(factory.calls) == 4
    # Both entries retained under the patched cap are now older than the
    # patched TTL: checkout discards them and the fresh connection is retained.
    assert all(conn.close_count == 1 for conn in factory.created[:-1]), (
        "an idle connection older than the patched TTL was not discarded"
    )
    assert len(_entries(pool)) == 1 and _entries(pool)[0].conn is factory.created[-1]
    assert factory.created[-1].close_count == 0


def test_idle_expiry_is_checked_on_checkout_with_no_reaper(
    pool, signed_token, monkeypatch, clock,
):
    monkeypatch.setattr(pool, "_IDLE_TTL", 0.0)
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    first = factory.created[0]
    assert len(_entries(pool)) == 1
    assert _entries(pool)[0].last_used == 0.0

    clock.now = 1.0
    assert len(_entries(pool)) == 1, "a background reaper removed the idle entry"
    assert first.close_count == 0, "the idle socket was closed before checkout"

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    assert first.close_count == 1, "the expired connection was not closed on checkout"
    assert len(factory.calls) == 2
    assert len(_entries(pool)) == 1
    assert _entries(pool)[0].last_used == 1.0


# ---------- B19: the exact stale-socket re-send matrix ----------


def test_pooled_request_raise_before_response_resends_once_with_identical_body(
    pool, signed_token, monkeypatch, clock,
):
    stale = FakeConn()
    fresh = FakeConn()
    closed_before_resend = []

    def on_create(index, timeout):
        if index == 2:
            closed_before_resend.append(stale.close_count)

    factory = _install_factory(
        pool, monkeypatch, ConnFactory([stale, fresh], on_create=on_create),
    )

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    stale.request_error = http.client.RemoteDisconnected("remote end closed")

    assert decrypt_token(signed_token, bridge=_fake_bridge, timeout=7) == URL

    assert stale.close_count == 1, "the stale socket was not discarded on the failure path"
    assert closed_before_resend == [1], "the stale socket was still open when the re-send began"
    assert fresh.close_count == 0
    assert len(factory.calls) == 2, "expected exactly one fresh re-send connection"
    assert factory.created[0] is stale and factory.created[1] is fresh
    assert stale.request_bodies[-1] == fresh.request_bodies[0] == _post_body(signed_token)
    # getresponse() runs once per attempt: the first, successful attempt used
    # the pooled socket once; the failed attempt raised in request() before it.
    assert stale.getresponse_count == 1
    assert fresh.getresponse_count == 1
    assert len(_entries(pool)) == 1 and _entries(pool)[0].conn is fresh
    # The stepped clock stays at 0.0 here, so each factory call receives the
    # full remaining budget of its own attempt (30.0, then 7.0).
    assert factory.calls[0][2] == 30.0 and factory.calls[1][2] == 7.0


def test_pooled_getresponse_raise_counts_as_no_bytes_and_resends_once(
    pool, signed_token, monkeypatch,
):
    stale = FakeConn()
    fresh = FakeConn()
    closed_before_resend = []

    def on_create(index, timeout):
        if index == 2:
            closed_before_resend.append(stale.close_count)

    factory = _install_factory(
        pool, monkeypatch, ConnFactory([stale, fresh], on_create=on_create),
    )

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    # The first POST answered successfully; arm the same pooled socket to fail
    # inside getresponse() on its next use.
    stale.getresponse_error = http.client.RemoteDisconnected("no reply")

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert stale.close_count == 1, "the stale socket was not discarded on the failure path"
    assert closed_before_resend == [1], "the stale socket was still open when the re-send began"
    assert fresh.close_count == 0
    assert len(factory.calls) == 2
    assert stale.getresponse_count == 2
    assert fresh.getresponse_count == 1
    assert fresh.request_bodies == [_post_body(signed_token)]
    assert len(_entries(pool)) == 1 and _entries(pool)[0].conn is fresh


def test_fresh_connection_failure_is_never_resent(pool, signed_token, monkeypatch):
    fresh = FakeConn(request_error=OSError("connect refused"))
    factory = _install_factory(pool, monkeypatch, ConnFactory([fresh]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value).startswith("network failure calling /api/urlkey: ")
    assert len(str(caught.value)) <= 300
    assert len(factory.calls) == 1, "a fresh connection was re-sent"
    assert fresh.close_count == 1, "a failed fresh connection was not discarded"
    assert _entries(pool) == [], "a failed connection was left in the pool"


def test_fresh_getresponse_failure_is_discarded_and_never_resent(
    pool, signed_token, monkeypatch,
):
    conn = FakeConn(getresponse_error=http.client.RemoteDisconnected("no reply"))
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value).startswith("network failure calling /api/urlkey: ")
    assert len(factory.calls) == 1, "a fresh getresponse failure was re-sent"
    assert conn.getresponse_count == 1
    assert conn.close_count == 1, "a failed fresh connection was not discarded"
    assert _entries(pool) == [], "a failed connection was left in the pool"


def test_pooled_failure_after_getresponse_returned_is_never_resent(
    pool, signed_token, monkeypatch,
):
    conn = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    conn.response.read_error = OSError("socket died while reading the body")

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value).startswith("network failure calling /api/urlkey: ")
    assert len(str(caught.value)) <= 300
    assert len(factory.calls) == 1, "a response had been returned, yet a re-send happened"
    assert conn.getresponse_count == 2
    assert conn.close_count == 1, "a pooled connection that failed in read() was not discarded"
    assert _entries(pool) == [], "a failed pooled connection was left in the pool"


def test_two_stale_failures_still_produce_at_most_one_resend(
    pool, signed_token, monkeypatch,
):
    stale = FakeConn()
    second = FakeConn(request_error=http.client.RemoteDisconnected("again"))
    factory = _install_factory(pool, monkeypatch, ConnFactory([stale, second]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    stale.request_error = http.client.RemoteDisconnected("stale")

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value).startswith("network failure calling /api/urlkey: ")
    assert len(factory.calls) == 2, "a second re-send was attempted"
    assert stale.request_bodies[-1] == second.request_bodies[0]
    assert stale.close_count == 1, "the stale socket was not discarded"
    assert second.close_count == 1, "the failed re-send connection was not discarded"
    assert _entries(pool) == [], "a failed connection was left in the pool"


def test_resend_is_skipped_when_the_original_deadline_is_exhausted(
    pool, signed_token, monkeypatch, clock,
):
    stale = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([stale]))

    assert decrypt_token(signed_token, bridge=_fake_bridge, timeout=2) == URL
    clock.now = 1.0
    stale.request_error = http.client.RemoteDisconnected("stale")

    def burn_budget(conn):
        clock.now = 10.0

    stale.on_request = burn_budget
    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge, timeout=2)

    assert str(caught.value) == TIMEOUT_MESSAGE
    assert len(factory.calls) == 1, "a re-send started with no budget left"
    assert stale.close_count == 1, "the failed stale socket was not discarded"
    assert _entries(pool) == [], "a failed connection was left in the pool"


# ---------- B21: error mapping, markers and the 300-character bound ----------


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_every_2xx_status_is_accepted_and_its_json_body_parsed(
    status, pool, signed_token, monkeypatch,
):
    # The contract accepts the whole 2xx range, not merely status == 200.  The
    # fake supplies a valid JSON body even at 204; no real HTTP layer is here.
    conn = FakeConn(status=status)
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert conn.response.read_count == 1
    assert len(factory.calls) == 1, "a 2xx status triggered an error or re-send"
    assert len(_entries(pool)) == 1


@pytest.mark.parametrize("case,expected", [
    ("status_404", "HTTP 404 from /api/urlkey"),
    ("status_503", "HTTP 503 from /api/urlkey"),
    ("bad_json", "/api/urlkey returned invalid JSON"),
    ("non_object", "/api/urlkey returned a non-object response"),
])
def test_exact_error_messages_for_status_and_json(
    case, expected, pool, signed_token, monkeypatch,
):
    if case.startswith("status_"):
        conn = FakeConn(status=int(case.split("_")[1]))
    elif case == "bad_json":
        conn = FakeConn(body=b"nope")
    else:
        conn = FakeConn(body=b"[1,2]")
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value) == expected
    assert "Traceback" not in str(caught.value)
    assert len(str(caught.value)) <= 300
    assert len(factory.calls) == 1, "an HTTP/JSON error triggered a re-send"


@pytest.mark.parametrize("status", [301, 302, 307, 399, 400, 503])
def test_non_2xx_statuses_including_redirects_raise_and_are_not_followed(
    status, pool, signed_token, monkeypatch,
):
    # The pooled path does not follow redirects: a 3xx is just a non-2xx status.
    conn = FakeConn(status=status)
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert str(caught.value) == f"HTTP {status} from /api/urlkey"
    assert len(factory.calls) == 1, "a redirect was followed or the POST was re-sent"
    assert conn.response.read_count == 1


@pytest.mark.parametrize("error", [
    OSError("E" * 1000),
    http.client.HTTPException("bad HTTP reply"),
    ssl.SSLError("certificate problem"),
    socket.timeout("read timed out"),
])
def test_transport_errors_are_bounded_network_messages(error, pool, signed_token, monkeypatch):
    conn = FakeConn(request_error=error)
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    message = str(caught.value)
    assert message.startswith("network failure calling /api/urlkey: ")
    assert "Traceback" not in message
    assert len(message) <= 300
    assert len(factory.calls) == 1


def test_node_bridge_error_markers_survive_the_pooled_default_path(
    pool, signed_token, monkeypatch,
):
    runtime = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    runtime.shutdown()
    reply = json.dumps({"ok": False, "error": "LEADING_MARKER:" + "x" * 1000}).encode() + b"\n"
    process = ScriptedBridge(reply=reply)
    monkeypatch.setattr(runtime, "_new_process", lambda path: process)
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    with pytest.raises(NodeBridgeError) as caught:
        decrypt_token(signed_token)

    message = str(caught.value)
    assert "LEADING_MARKER:" in message
    assert "x" * 1000 not in message
    assert "Traceback" not in message
    assert len(message) <= 300
    assert factory.calls == [], "the bridge failed but the pool was consulted"
    runtime.shutdown()


# ---------- B20: thread safety, fork safety, shutdown, hook registration ----------


def test_eight_barriered_posts_use_distinct_connections_without_holding_the_lock(
    pool, tokens_for, monkeypatch,
):
    request_barrier = threading.Barrier(8, timeout=5)
    getresponse_barrier = threading.Barrier(8, timeout=5)
    read_barrier = threading.Barrier(8, timeout=5)
    owners = []
    owners_lock = threading.Lock()

    def factory_call(host, port, timeout):
        conn = FakeConn()
        with owners_lock:
            owners.append(conn)
        return conn

    def on_request(conn):
        # If the pool lock were held during I/O, the eighth thread could never
        # reach this barrier; the failure would be a BarrierTimeout, not a ratio.
        request_barrier.wait()
        with owners_lock:
            conn.thread = threading.get_ident()

    def on_getresponse(conn):
        getresponse_barrier.wait()

    def on_read(response):
        read_barrier.wait()

    original_factory = ConnFactory()
    def make(host, port, timeout):
        conn = factory_call(host, port, timeout)
        conn.on_request = on_request
        conn.on_getresponse = on_getresponse
        conn.response.on_read = on_read
        original_factory.calls.append((host, port, timeout))
        original_factory.created.append(conn)
        return conn

    _install_factory(pool, monkeypatch, make)
    tokens, urls = tokens_for(8)

    outcomes = _require_batch().decrypt_tokens(tokens, bridge=_fake_bridge, max_workers=8)

    assert [outcome.value for outcome in outcomes] == urls
    assert len(original_factory.calls) == 8
    assert len({id(conn) for conn in owners}) == 8
    assert len({conn.thread for conn in owners}) == 8
    assert all(conn.getresponse_count == 1 for conn in owners)
    assert all(conn.response.read_count == 1 for conn in owners)


def test_fork_drops_inherited_connections_silently_and_creates_lazily(
    pool, signed_token, monkeypatch,
):
    parent = FakeConn()
    child = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([parent, child]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    assert len(_entries(pool)) == 1

    monkeypatch.setattr(pool, "getpid", lambda: 424242)

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    assert parent.close_count == 0
    assert parent.teardown_calls == [], "the child signalled an inherited connection"
    assert len(factory.calls) == 2, "the child did not create its own connection lazily"
    assert factory.created[1] is child

    pool.shutdown()
    assert parent.close_count == 0, "child shutdown touched a parent-owned socket"
    assert parent.teardown_calls == []
    assert child.close_count == 1


def test_pid_change_mid_post_never_closes_the_inherited_connection(
    pool, signed_token, monkeypatch,
):
    # The checkout happens under the parent PID, then the POST is in flight
    # when the child PID becomes visible.  An inherited connection must be
    # dropped silently, not closed, signalled or retained by the child.
    conn = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))
    current_pid = [os.getpid()]
    monkeypatch.setattr(pool, "getpid", lambda: current_pid[0])

    def flip_pid(fake_conn):
        current_pid[0] = 987654

    conn.on_request = flip_pid

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    assert len(factory.calls) == 1
    assert conn.close_count == 0, "the child closed a connection inherited mid-POST"
    assert conn.teardown_calls == [], "the child signalled an inherited connection"
    assert conn not in [entry.conn for entry in _entries(pool)]

    pool.shutdown()
    assert conn.close_count == 0, "child shutdown closed an inherited connection"
    assert conn.teardown_calls == []


def test_shutdown_closes_owned_idle_connections_and_empties_the_pool(
    pool, signed_token, monkeypatch,
):
    # Concurrent checkouts populate the pool with owned idle connections;
    # sequential posts would reuse a single socket (contract Example row 1).
    factory = _concurrent_posts(pool, monkeypatch, 3, signed_token)
    retained = [entry.conn for entry in _entries(pool)]
    assert len(retained) == 3

    pool.shutdown()

    assert all(conn.close_count == 1 for conn in retained)
    assert _entries(pool) == []


def test_reentrant_close_during_discard_does_not_deadlock(
    pool, signed_token, monkeypatch, clock,
):
    reentries = []
    reentered = [False]
    original_checkout = pool._checkout

    class ReentrantConn(FakeConn):
        def close(self):
            super().close()
            if not reentered[0]:
                reentered[0] = True
                reentries.append(self)
                original_checkout(POOL_KEY, clock() + 10.0)

    def must_complete(target):
        box = {}

        def worker():
            try:
                box["value"] = target()
            except BaseException as exc:
                box["error"] = exc

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        thread.join(5)
        # A join-with-timeout deadlock detector, not a timing ratio.
        assert not thread.is_alive(), "close() re-entering pool code deadlocked a discard path"
        if "error" in box:
            raise box["error"]
        return box.get("value")

    # Idle expiry on checkout discards the stale socket.
    monkeypatch.setattr(pool, "_IDLE_TTL", 0.0)
    stale = ReentrantConn()
    _install_factory(pool, monkeypatch, ConnFactory([stale]))

    def idle_expiry():
        assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
        clock.now = 1.0
        assert decrypt_token(signed_token, bridge=_fake_bridge) == URL

    must_complete(idle_expiry)
    assert stale.close_count == 1
    assert reentries == [stale]

    # Start the cap phase from an empty pool: the replacement connection from
    # the expiry phase is still idle and unexpired under _IDLE_TTL = 30, so a
    # ninth POST could legitimately reuse it.  shutdown() closes only this
    # process-owned idle socket (the reentrant stale socket was discarded).
    pool.shutdown()
    assert _entries(pool) == []
    assert stale.close_count == 1

    # A cap-full check-in discards the surplus connection.
    monkeypatch.setattr(pool, "_IDLE_TTL", 30.0)
    reentered[0] = False
    reentries.clear()

    def cap_full():
        return _concurrent_posts(
            pool, monkeypatch, 9, signed_token,
            ConnFactory([ReentrantConn() for _ in range(9)]),
        )

    factory = must_complete(cap_full)
    assert len(factory.calls) == 9
    assert sum(conn.close_count for conn in factory.created) >= 1
    assert reentries, "the cap-full discard never reached close()"


def test_lazy_module_import_registers_fork_and_atexit_hooks(pool, monkeypatch):
    fork_calls = []
    atexit_calls = []
    saved = getattr(pool, "_register_at_fork", _MISSING)

    try:
        with monkeypatch.context() as scoped:
            scoped.setattr(os, "register_at_fork", lambda **kwargs: fork_calls.append(kwargs))
            scoped.setattr(atexit, "register", lambda fn, *a, **k: atexit_calls.append((fn, a, k)))
            importlib.reload(pool)
        assert fork_calls == [{"after_in_child": pool._after_in_child}], fork_calls
        assert any(call[0] is pool.shutdown for call in atexit_calls), atexit_calls
    finally:
        if saved is not _MISSING:
            monkeypatch.setattr(pool, "_register_at_fork", saved)
        importlib.reload(pool)
        pool.shutdown()


def test_stdlib_only_and_new_connection_is_the_only_connection_source(
    pool, signed_token, monkeypatch,
):
    _require_selector()
    data = __import__("tomllib").loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert data["project"]["dependencies"] == ["cryptography>=41"]

    # Concurrent checkouts prove every POST came from the patched factory,
    # rather than from some other connection source.
    factory = _concurrent_posts(pool, monkeypatch, 3, signed_token)
    assert len(factory.calls) == 3
    assert sorted(len(conn.request_bodies) for conn in factory.created) == [1, 1, 1]


def test_http_pool_lazy_import_adds_no_third_party_module_in_a_clean_process(monkeypatch):
    script = """
import sys
import brave_url_decloak.decrypt
assert "brave_url_decloak.decrypt._http_pool" not in sys.modules
baseline = set(sys.modules)
import brave_url_decloak.decrypt._http_pool
new = set(sys.modules) - baseline
third_party = sorted(
    name for name in new
    if name.split(".")[0] not in sys.stdlib_module_names
    and name.split(".")[0] != "brave_url_decloak"
)
assert third_party == [], f"non-stdlib imports on pool import: {third_party}"
"""
    # Restore the real Popen only for this Python import audit.  No Node and no
    # network are involved; the autouse fence still governs every other test.
    with monkeypatch.context() as scoped:
        scoped.setattr(subprocess, "Popen", _REAL_POPEN)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
        )
    assert result.returncode == 0, result.stdout + result.stderr


# ---------- deadline table ----------


def test_one_deadline_bounds_connect_write_getresponse_and_read(
    clock, pool, signed_token, monkeypatch,
):
    conn = FakeConn()

    def on_create(index, timeout):
        clock.now = 1.0

    def on_request(fake_conn):
        clock.now = 2.0

    def on_getresponse(fake_conn):
        clock.now = 3.0

    def on_read(response):
        clock.now = 4.0

    conn.on_request = on_request
    conn.on_getresponse = on_getresponse
    conn.response.on_read = on_read
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn], on_create=on_create))
    checkins = _spy_checkin(pool, monkeypatch)

    assert decrypt_token(signed_token, bridge=_fake_bridge, timeout=7) == URL

    # One deadline is set at entry with clock 0.0: 0 + 7 == 7.  Each phase
    # recomputes remaining BEFORE it starts, from the clock reading the library
    # can see at that moment: connect at 0.0 -> 7.0, write at 1.0 -> 6.0,
    # getresponse at 2.0 -> 5.0, read at 3.0 -> 4.0.  The callbacks advance the
    # clock only after their own call, so 6.0/5.0/4.0 are not observable there.
    assert factory.calls == [("search.brave.com", 443, 7.0)]
    assert conn.timeout_values == [6.0, 5.0, 4.0]
    assert conn.sock.timeouts == [6.0, 5.0, 4.0]
    assert conn.getresponse_count == 1 and conn.response.read_count == 1
    assert len(checkins) == 1 and checkins[0][2] == 4.0
    assert _entries(pool)[0].last_used == 4.0


@pytest.mark.parametrize("phase", ["connect", "write", "getresponse", "read"])
def test_exhausted_deadline_stops_before_each_io_phase(
    phase, clock, pool, signed_token, monkeypatch,
):
    conn = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    if phase == "connect":
        clock.now = 10.0
        clock.values = [0.0, 10.0]  # entry budget, then expired budget at connect
    elif phase == "write":
        # Step the clock as the connection is created, after the connect budget
        # has been computed: write then sees an exhausted budget.  Advancing it
        # inside checkout would exhaust the budget at connect instead.
        factory = _install_factory(
            pool, monkeypatch,
            ConnFactory([conn], on_create=lambda index, timeout: setattr(clock, "now", 10.0)),
        )
    elif phase == "getresponse":
        conn.on_request = lambda fake_conn: setattr(clock, "now", 10.0)
    else:
        conn.on_getresponse = lambda fake_conn: setattr(clock, "now", 10.0)

    with pytest.raises(DerivationServiceError) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge, timeout=2)

    assert str(caught.value) == TIMEOUT_MESSAGE
    assert "Traceback" not in str(caught.value)
    if phase == "connect":
        assert factory.calls == []
    if phase == "write":
        assert len(factory.calls) == 1, "the write phase was not reached"
        assert conn.request_bodies == []
        assert conn.close_count == 1, "a connection discarded at write was not closed"
        assert _entries(pool) == []
    if phase == "getresponse":
        assert len(conn.request_bodies) == 1 and conn.getresponse_count == 0
        assert conn.close_count == 1, "a connection discarded before getresponse was not closed"
        assert _entries(pool) == []
    if phase == "read":
        assert conn.getresponse_count == 1 and conn.response.read_count == 0
        assert conn.close_count == 1, "a connection discarded before read was not closed"
        assert _entries(pool) == []


def test_checkout_lock_wait_consumes_the_single_deadline(clock, pool, signed_token, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    original_checkout = pool._checkout

    def holding_checkout(key, deadline):
        entered.set()
        assert release.wait(5), "the checkout wrapper was never released"
        return original_checkout(key, deadline)

    monkeypatch.setattr(pool, "_checkout", holding_checkout)

    def call():
        return decrypt_token(signed_token, bridge=_fake_bridge, timeout=2)

    box = {}

    def target():
        try:
            box["value"] = call()
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    assert entered.wait(5), "the POST never reached checkout"
    clock.now = 10.0
    release.set()
    thread.join(5)
    assert not thread.is_alive()
    assert isinstance(box.get("error"), DerivationServiceError), box
    assert str(box["error"]) == TIMEOUT_MESSAGE
    assert factory.calls == [], "an expired checkout wait still opened a connection"


# ---------- B23: CLI ----------


def test_cli_default_pool_path_keeps_output_order_and_exit_code(
    pool, signed_token, monkeypatch, capsys,
):
    runtime = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    cli_runtime = importlib.import_module("brave_url_decloak.decrypt._cli_runtime")
    runtime.shutdown()
    monkeypatch.setattr(cli_runtime, "_make_pool", lambda workers: ThreadPoolExecutor(workers))
    processes = []
    # The CLI builds its bridge through _cli_runtime.PersistentBridge, whose
    # seam is _cli_runtime._new_process, not _api_runtime._new_process.
    monkeypatch.setattr(cli_runtime, "_new_process", lambda path: processes.append(
        ScriptedBridge()
    ) or processes[-1])
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)
    factory = _install_factory(pool, monkeypatch, ConnFactory())

    items = [signed_token] * 3
    assert decrypt_cli.main(items) == 0
    captured = capsys.readouterr()

    assert captured.out.splitlines() == [f"{i}. {URL}" for i in (1, 2, 3)]
    assert captured.err == ""
    assert len(processes) == 1
    assert len(factory.calls) == 1, "the CLI did not reuse the pooled connection"
    runtime.shutdown()


def test_cli_help_and_no_args_leave_the_pool_untouched(
    pool, monkeypatch, capsys,
):
    cli_runtime = importlib.import_module("brave_url_decloak.decrypt._cli_runtime")
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    calls = []
    monkeypatch.setattr(cli_runtime, "_make_pool", lambda *a, **k: calls.append("pool"))
    monkeypatch.setattr(cli_runtime, "_new_process", _forbidden)

    assert decrypt_cli.main(["--help"]) == 0
    assert "usage: brave-decrypt" in capsys.readouterr().out
    assert decrypt_cli.main([]) == 2
    assert "usage: brave-decrypt" in capsys.readouterr().err
    assert calls == [] and factory.calls == []


def test_cli_name_override_keeps_its_existing_seam(
    pool, signed_token, monkeypatch, capsys,
):
    runtime = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    cli_runtime = importlib.import_module("brave_url_decloak.decrypt._cli_runtime")
    runtime.shutdown()
    monkeypatch.setattr(cli_runtime, "_make_pool", lambda workers: ThreadPoolExecutor(workers))
    monkeypatch.setattr(cli_runtime, "_new_process", lambda path: ScriptedBridge())
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    posts = []

    def post(url, payload, timeout):
        posts.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)

    assert decrypt_cli.main([signed_token]) == 0
    assert capsys.readouterr().out == f"1. {URL}\n"
    assert len(posts) == 1 and posts[0][0] == URLKEY_URL
    assert factory.calls == [], "the CLI override consulted the pool"
    runtime.shutdown()


# ---------- B24: verbatim one-shot and Feature 1 ----------


def test_one_shot_default_http_post_still_uses_urlopen_and_maps_errors(pool, monkeypatch):
    _require_selector()
    seen = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"evaluated_element":"e","proof":"p"}'

    def urlopen(req, timeout):
        seen.append((req, timeout))
        return Response()

    monkeypatch.setattr(decrypt_pkg._api.urllib.request, "urlopen", urlopen)
    assert decrypt_pkg._api.default_http_post(URLKEY_URL, {"a": 1}, 7) == {
        "evaluated_element": "e", "proof": "p",
    }
    request, timeout = seen[0]
    assert timeout == 7
    assert request.full_url == URLKEY_URL
    assert request.data == b'{"a": 1}'
    # The function itself sets only Content-Type; the Connection: close seen on
    # the wire is added by urllib's handler, not by this Request (behaviour 24).
    assert request.get_header("Connection") is None
    assert request.header_items() == [("Content-type", "application/json")]

    def http_error(req, timeout):
        raise decrypt_pkg._api.urllib.error.HTTPError(req.full_url, 503, "no", {}, None)

    monkeypatch.setattr(decrypt_pkg._api.urllib.request, "urlopen", http_error)
    with pytest.raises(DerivationServiceError) as caught:
        decrypt_pkg._api.default_http_post(URLKEY_URL, {}, 7)
    assert str(caught.value) == "HTTP 503 from /api/urlkey"


def test_feature_one_batch_api_and_public_surface_are_unaffected(
    pool, tokens_for, monkeypatch,
):
    _require_batch()
    _require_selector()
    assert str(inspect.signature(decrypt_token)) == DECRYPT_TOKEN_SIGNATURE
    assert str(inspect.signature(decrypt_url)) == DECRYPT_URL_SIGNATURE
    public = {name for name in dir(decrypt_pkg) if not name.startswith("_")}
    assert public - {"cli"} == EXPECTED_PUBLIC

    batch = _require_batch()
    workers = []
    original_make_pool = batch._make_pool

    def make_pool(workers_value):
        workers.append(workers_value)
        return original_make_pool(workers_value)

    monkeypatch.setattr(batch, "_make_pool", make_pool)
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    tokens, urls = tokens_for(5)
    ops = []

    def bridge(payload):
        ops.append(payload["op"])
        return _fake_bridge(payload)

    outcomes = batch.decrypt_tokens(tokens, bridge=bridge)

    assert [outcome.value for outcome in outcomes] == urls
    assert all(
        isinstance(outcome, DecryptOutcome) and outcome.ok and outcome.error is None
        for outcome in outcomes
    )
    assert Counter(ops) == {"blind": 5, "finalize": 5}
    assert workers == [5]
    assert sum(len(conn.request_bodies) for conn in factory.created) == 5


# ---------- B25: BaseException propagation ----------


@pytest.mark.parametrize("exc_type", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_base_exception_from_default_post_propagates_without_checkin(
    exc_type, pool, signed_token, monkeypatch,
):
    conn = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    boom = exc_type("stop now")
    conn.request_error = boom
    checkins = _spy_checkin(pool, monkeypatch)

    with pytest.raises(exc_type) as caught:
        decrypt_token(signed_token, bridge=_fake_bridge)

    assert caught.value is boom
    assert len(factory.calls) == 1, "a BaseException was treated as a stale socket"
    # The spy is installed after the warm-up POST, so it observes only the
    # second call: a BaseException path never checks the socket back in.
    assert len(checkins) == 0, "a BaseException path checked a connection in"
    assert _entries(pool) == []
    assert conn.close_count == 0, "a BaseException path closed a connection"
    assert conn.teardown_calls == []


def test_base_exception_propagates_through_the_batch(pool, tokens_for, monkeypatch):
    conn = FakeConn()
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))
    tokens, _ = tokens_for(1)

    assert _require_batch().decrypt_tokens(tokens, bridge=_fake_bridge)  # warm the pool
    conn.request_error = KeyboardInterrupt("batch stop")

    with pytest.raises(KeyboardInterrupt):
        _require_batch().decrypt_tokens(tokens, bridge=_fake_bridge)

    assert len(factory.calls) == 1
    assert conn.close_count == 0, "a BaseException path closed a connection"
    assert conn.teardown_calls == []
    assert _entries(pool) == []


def test_base_exception_propagates_out_of_the_cli_without_output(
    pool, signed_token, monkeypatch, capsys,
):
    runtime = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    cli_runtime = importlib.import_module("brave_url_decloak.decrypt._cli_runtime")
    runtime.shutdown()
    monkeypatch.setattr(cli_runtime, "_make_pool", lambda workers: ThreadPoolExecutor(workers))
    monkeypatch.setattr(cli_runtime, "_new_process", lambda path: ScriptedBridge())
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)
    # Raise from the pooled POST rather than from the bridge, so the assertion
    # below observes a real connection on a BaseException path.
    conn = FakeConn(request_error=KeyboardInterrupt("cli stop"))
    factory = _install_factory(pool, monkeypatch, ConnFactory([conn]))

    with pytest.raises(KeyboardInterrupt):
        decrypt_cli.main([signed_token])

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Traceback" not in captured.err
    assert len(factory.calls) == 1
    assert conn.close_count == 0, "a BaseException path closed a connection"
    assert conn.teardown_calls == []
    assert _entries(pool) == []
    runtime.shutdown()


@pytest.mark.parametrize("exc_type", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_base_exceptions_propagate_out_of_checkout_and_shutdown(
    exc_type, pool, signed_token, monkeypatch,
):
    factory = _install_factory(pool, monkeypatch, ConnFactory())
    assert decrypt_token(signed_token, bridge=_fake_bridge) == URL
    conn = factory.created[0]

    def raise_from_clock():
        raise exc_type("clock")

    # Scoped so the fixture teardown keeps the real clock.
    with monkeypatch.context() as scoped:
        scoped.setattr(pool, "clock", raise_from_clock)
        with pytest.raises(exc_type):
            pool._checkout(POOL_KEY, 0.0)
    assert conn.close_count == 0, "a BaseException in checkout closed a pooled socket"

    def raise_from_getpid():
        raise exc_type("pid")

    # Scope this patch: the pool fixture's teardown calls shutdown(), which
    # must see the real getpid or the teardown (and the atexit hook) breaks.
    with monkeypatch.context() as scoped:
        scoped.setattr(pool, "getpid", raise_from_getpid)
        with pytest.raises(exc_type):
            pool.shutdown()
    assert conn.close_count == 0, "a BaseException in shutdown closed a pooled socket"
    assert conn.teardown_calls == []
