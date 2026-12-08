"""Executable specification for tasks/api-speed/CONTRACT.md.

Authored from the contract only; no file under ``src/`` was opened.  Every
observation goes through a contract-listed seam.  The private runtime module is
imported lazily in a fixture so its absence is reported as a red test rather
than breaking collection.  No network calls and no real Node process occur.
"""

from __future__ import annotations

import base64
import importlib
import inspect
import json
import os
import shutil
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from brave_url_decloak import decrypt as decrypt_pkg
from brave_url_decloak.decrypt import (
    DecryptError,
    DerivationServiceError,
    InvalidCloakDataError,
    NodeBridgeError,
    PoprfRejectedError,
    decrypt_token,
    decrypt_url,
)
# Importing the cli submodule binds `cli` on the package as a side effect; a
# fresh-interpreter check shows the baseline package has no such attribute.
# Capture the declared export surface before that import happens.
_PUBLIC_SURFACE_BEFORE_CLI_IMPORT = frozenset(
    name for name in dir(decrypt_pkg) if not name.startswith("_")
)
from brave_url_decloak.decrypt import cli as decrypt_cli

# Captured before the autouse fence below replaces Popen.  One test deliberately
# exercises the real local one-shot bridge; every other test stays fenced.
_REAL_POPEN = subprocess.Popen

DOMAIN = b"urlcloak-ct-v1"
KEY = bytes(range(32))
URL = "https://example.com/path"
# The scheme is carried in the flags byte, not in the AES-GCM plaintext:
# this matches tests/test_decrypt.py:make_token() and the baseline convention.
URL_PLAINTEXT = b"example.com/path"
DERIVATION_REPLY = {"evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y="}
CLOAK_URL_TEMPLATE = "https://search.brave.com/go/v1#{}"

DECRYPT_TOKEN_SIGNATURE = (
    "(token: 'str', *, http_post: 'HttpPost | None' = None, "
    "bridge: 'Bridge | None' = None, timeout: 'float' = 30.0) -> 'str'"
)
DECRYPT_URL_SIGNATURE = "(url: 'str', **kwargs) -> 'str'"


# ---------- contract-derived helpers (external boundaries only) ----------


def _forbidden(*args, **kwargs):
    raise AssertionError("a forbidden path was taken: " + repr((args, kwargs)))


def _make_signed_token(private=None, plaintext=URL_PLAINTEXT):
    """A valid token built locally, shaped exactly like the existing fixtures.

    ``private`` lets a batch share one signing key while varying the plaintext;
    ``plaintext`` lets distinct inputs produce distinct output URLs.
    """
    private = private if private is not None else Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    iv = bytes(range(12, 24))
    ciphertext = AESGCM(KEY).encrypt(iv, plaintext, None)
    flags = 0x80 | 3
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
    raw += private.sign(DOMAIN + raw)
    return (
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        base64.b64encode(public_raw).decode("ascii"),
    )


def _state_for(payload):
    """Payload-derived state: a worker hardcoding a state cannot pass."""
    return base64.b64encode(("echo:" + payload["infoB64"]).encode()).decode()


def _fake_bridge(payload):
    if payload["op"] == "blind":
        return {
            "ok": True,
            "states": [_state_for(payload)],
            "blindedMessages": ["YmxpbmRlZA=="],
        }
    return {"ok": True, "outputs": [base64.b64encode(KEY + b"\xbb" * 32).decode()]}


def _blind_payload(token):
    info = base64.b64encode(
        json.dumps({"d": "urlkey", "sid": token[:40]}, separators=(",", ":")).encode()
    ).decode()
    return {
        "op": "blind",
        "publicKeyB64": "fake-key",
        "inputsB64": [base64.b64encode(b"3").decode()],
        "infoB64": info,
    }


def _expected_post_payload(token):
    return {"sid": token[:40], "blinded_element": "YmxpbmRlZA=="}


class FakeProcess:
    """A pipe worker injected at ``_api_runtime._new_process``.

    It answers contract-shaped blind/finalize payloads and records every
    external interaction, including all the teardown calls the contract says
    must NOT happen on an inherited worker.
    """

    def __init__(
        self,
        replies=(),
        *,
        read_error=None,
        write_error=None,
        block_on_read=None,
        overlap=None,
        read_delay=0.005,
        spawn_delay=0.0,
    ):
        self.replies = list(replies)
        self.read_error = read_error
        self.write_error = write_error
        self.block_on_read = block_on_read
        self.overlap = overlap
        self.read_delay = read_delay
        self.spawn_delay = spawn_delay
        self.written = []
        self.read_timeouts = []
        self.close_count = 0
        self.terminate_count = 0
        self.kill_count = 0
        self.wait_count = 0
        self._busy = False
        self._started = False

    def write_line(self, data):
        if self.overlap is not None:
            with self.overlap["lock"]:
                if self._busy:
                    self.overlap["seen"].append("second write while first read in flight")
                self._busy = True
        self.written.append(bytes(data))
        if self.write_error is not None:
            raise self.write_error

    def read_line(self, timeout):
        self.read_timeouts.append(timeout)
        if self.block_on_read is not None:
            assert self.block_on_read.wait(3), "read gate was never released"
        if self.spawn_delay and not self._started:
            self._started = True
            time.sleep(self.spawn_delay)  # simulated Node/WASM startup, no real Node
        if self.overlap is not None:
            time.sleep(self.read_delay)  # widen the in-flight window deterministically
            with self.overlap["lock"]:
                if not self._busy:
                    self.overlap["seen"].append("read without a matching write")
                self._busy = False
        if self.read_error is not None:
            raise self.read_error
        if self.replies:
            nxt = self.replies.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return json.dumps(_fake_bridge(json.loads(self.written[-1]))).encode() + b"\n"

    def close(self):
        self.close_count += 1

    def terminate(self):
        self.terminate_count += 1

    def kill(self):
        self.kill_count += 1

    def wait(self, timeout=None):
        self.wait_count += 1


class Spawner:
    """The ``_new_process`` seam: records every worker the library creates."""

    def __init__(self):
        self.created = []
        self.next_processes = []

    def __call__(self, bridge_path):
        proc = (
            self.next_processes.pop(0)
            if self.next_processes
            else FakeProcess()
        )
        self.created.append(proc)
        return proc


# ---------- fixtures ----------


@pytest.fixture(autouse=True)
def _no_real_node(monkeypatch):
    """Fence: a real subprocess must never be started by this suite."""
    monkeypatch.setattr(subprocess, "Popen", _forbidden)


@pytest.fixture
def runtime():
    """The private runtime module (absent before the feature lands)."""
    module = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    module.shutdown()  # a fresh singleton for every test
    yield module
    module.shutdown()


@pytest.fixture
def signed_token(monkeypatch):
    token, public_b64 = _make_signed_token()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    return token


@pytest.fixture
def spawner(runtime, monkeypatch):
    instance = Spawner()
    monkeypatch.setattr(runtime, "_new_process", instance)
    return instance


class _PostRecorder(list):
    """List-compatible POST spy that is also callable as ``http_post``.

    ``decrypt_token`` selects ``http_post or default_http_post``; a plain list
    is falsy when empty (and then raises ``TypeError`` once it is populated).
    Staying truthy keeps the injected recorder selected on every call while
    ``len``, iteration and ``== []`` keep the existing call-count assertions.
    """

    def __bool__(self):
        return True

    def __call__(self, url, payload, timeout):
        self.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)


@pytest.fixture
def post_spy(monkeypatch):
    calls = _PostRecorder()
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", calls)
    return calls


# ---------- B1 / B2: transparent warm default and per-token protocol ----------


def test_default_path_warms_one_worker_lazily_and_reuses_it(signed_token, spawner, post_spy, monkeypatch):
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)

    assert spawner.created == [], "a worker was created before the first call"

    results = [decrypt_token(signed_token, http_post=post_spy) for _ in range(3)]
    results.append(decrypt_url(CLOAK_URL_TEMPLATE.format(signed_token), http_post=post_spy))

    assert results == [URL] * 4
    assert len(spawner.created) == 1, "plain calls did not share one persistent worker"
    assert len(post_spy) == 4
    assert all(payload == _expected_post_payload(signed_token) for _, payload, _ in post_spy)


def test_each_token_sends_blind_then_finalize_once_with_no_batch_op(signed_token, spawner, post_spy):
    decrypt_token(signed_token, http_post=post_spy)
    decrypt_token(signed_token, http_post=post_spy)

    assert len(spawner.created) == 1
    proc = spawner.created[0]
    ops = [json.loads(line)["op"] for line in proc.written]
    assert Counter(ops) == {"blind": 2, "finalize": 2}
    assert set(ops) == {"blind", "finalize"}, "a batching op was sent to the worker"
    for offset in (0, 2):
        assert ops[offset:offset + 2] == ["blind", "finalize"]
    assert all(
        line.endswith(b"\n") for line in proc.written
    ), "a bridge request was not newline-framed"

    expected_info = base64.b64encode(
        json.dumps({"d": "urlkey", "sid": signed_token[:40]}, separators=(",", ":")).encode()
    ).decode()
    blind_payloads = [json.loads(line) for line in proc.written if json.loads(line)["op"] == "blind"]
    assert all(
        payload["infoB64"] == expected_info
        and payload["inputsB64"] == [base64.b64encode(b"3").decode()]
        for payload in blind_payloads
    )
    assert len(post_spy) == 2


@pytest.mark.parametrize("n", [1, 2, 5])
def test_n_default_calls_use_one_worker_with_alternating_framed_ops(
    n, signed_token, spawner, post_spy,
):
    for _ in range(n):
        assert decrypt_token(signed_token, http_post=post_spy) == URL

    assert len(spawner.created) == 1
    proc = spawner.created[0]
    assert [json.loads(line)["op"] for line in proc.written] == ["blind", "finalize"] * n
    assert all(line.endswith(b"\n") for line in proc.written)
    assert len(post_spy) == n


# ---------- B3: unchanged public surface and fail-closed validation ----------


def test_public_surface_and_required_seams_are_stable(runtime, signed_token, spawner, post_spy):
    assert str(inspect.signature(decrypt_token)) == DECRYPT_TOKEN_SIGNATURE
    assert str(inspect.signature(decrypt_url)) == DECRYPT_URL_SIGNATURE

    public = {name for name in dir(decrypt_pkg) if not name.startswith("_")}
    expected_public = {
        "DecryptError", "DerivationServiceError", "InvalidCloakDataError",
        "NodeBridgeError", "PoprfRejectedError", "decrypt_token", "decrypt_url",
        "DecryptOutcome", "decrypt_tokens", "decrypt_urls",
    }
    assert _PUBLIC_SURFACE_BEFORE_CLI_IMPORT == expected_public
    # `cli` is bound on the package by importing the submodule above (and by
    # other test modules), not exported by the package itself.  Compare the
    # package's declared surface, ignoring only that import side effect.
    assert public - {"cli"} == expected_public
    assert issubclass(InvalidCloakDataError, DecryptError)
    assert issubclass(NodeBridgeError, DecryptError)
    assert issubclass(PoprfRejectedError, DecryptError)
    assert issubclass(DerivationServiceError, DecryptError)

    for name in ("default_bridge", "default_http_post", "_default_bridge_call"):
        assert callable(getattr(decrypt_pkg._api, name)), f"missing seam _api.{name}"
    for name in ("get_default_bridge", "_new_process", "getpid", "_register_at_fork", "clock", "shutdown"):
        assert callable(getattr(runtime, name)), f"missing seam _api_runtime.{name}"

    # The public happy path is still the contract's happy path.
    assert decrypt_token(signed_token, http_post=post_spy) == URL


@pytest.mark.parametrize("case,expected,ops,posts", [
    ("bad_token", InvalidCloakDataError, [], 0),
    ("bad_signature", InvalidCloakDataError, [], 0),
    ("bad_blind_reply", NodeBridgeError, ["blind"], 0),
    # blind succeeds, so the one POST between blind and finalize has happened.
    ("bad_finalize_reply", PoprfRejectedError, ["blind", "finalize"], 1),
])
def test_default_path_validation_fails_closed(case, expected, ops, posts, signed_token, spawner, post_spy, monkeypatch):
    seen = []

    def chosen_bridge(timeout):
        def bridge(payload):
            seen.append(payload["op"])
            if case == "bad_blind_reply" and payload["op"] == "blind":
                return {"ok": True, "states": "not-a-list", "blindedMessages": ["YmxpbmRlZA=="]}
            if case == "bad_finalize_reply" and payload["op"] == "finalize":
                return {"ok": True, "outputs": []}
            return _fake_bridge(payload)
        return bridge

    monkeypatch.setattr(decrypt_pkg._api, "_default_bridge_call", chosen_bridge)
    if case == "bad_signature":
        wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        monkeypatch.setattr(
            decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64",
            base64.b64encode(wrong_key).decode(),
        )
    token = "not-a-cloak-token" if case == "bad_token" else signed_token

    with pytest.raises(expected):
        decrypt_token(token, http_post=post_spy)

    assert seen == ops
    assert len(post_spy) == posts


# ---------- B4: injection wins ----------


def test_injected_bridge_creates_no_worker_and_leaves_singleton_cold(
    signed_token, spawner, runtime, post_spy, monkeypatch,
):
    original_factory = decrypt_pkg._api._default_bridge_call
    seen = []
    monkeypatch.setattr(decrypt_pkg._api, "_default_bridge_call", lambda timeout: seen.append(timeout))
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)
    calls = []

    def bridge(payload):
        calls.append(payload["op"])
        return _fake_bridge(payload)

    assert decrypt_token(signed_token, bridge=bridge, http_post=post_spy) == URL
    assert calls == ["blind", "finalize"]
    assert seen == [], "injected bridge still selected the default path"
    assert spawner.created == [], "injected bridge spawned a library worker"

    # The injected call must not have warmed the process-wide singleton.
    monkeypatch.setattr(decrypt_pkg._api, "_default_bridge_call", original_factory)
    assert decrypt_token(signed_token, http_post=post_spy) == URL
    assert len(spawner.created) == 1, "injected call had warmed the default singleton"


@pytest.mark.parametrize("error_cls", [
    NodeBridgeError, PoprfRejectedError, InvalidCloakDataError, DerivationServiceError,
])
def test_injected_bridge_typed_errors_pass_through_unchanged(
    error_cls, signed_token, spawner, runtime, post_spy,
):
    sentinel = error_cls("typed failure")

    def bridge(payload):
        raise sentinel

    with pytest.raises(error_cls) as caught:
        decrypt_token(signed_token, bridge=bridge, http_post=post_spy)
    assert caught.value is sentinel
    assert spawner.created == []


# ---------- B5: serialized bridge I/O, overlapping HTTP ----------


def test_lock_serializes_pipe_io_but_http_posts_overlap(signed_token, spawner, post_spy, monkeypatch):
    overlap = {"lock": threading.Lock(), "seen": []}
    proc = FakeProcess(overlap=overlap, read_delay=0.01)
    spawner.next_processes.append(proc)
    both_in_post = threading.Barrier(2, timeout=3)
    post_errors = []

    def post(url, payload, timeout):
        try:
            both_in_post.wait()  # only possible if the bridge lock is released
        except BaseException as exc:
            post_errors.append(exc)
            raise
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)
    call_errors = []

    def call(_):
        try:
            return decrypt_token(signed_token, http_post=post)
        except BaseException as exc:
            call_errors.append(exc)
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(call, range(2)))

    assert call_errors == [] and post_errors == []
    assert results == [URL, URL]
    assert overlap["seen"] == [], "two requests were in flight on one pipe"
    assert Counter(json.loads(line)["op"] for line in proc.written) == {"blind": 2, "finalize": 2}


# ---------- B6: one clock()+timeout deadline ----------


def test_lock_wait_expiry_raises_without_touching_worker(signed_token, spawner, runtime, monkeypatch):
    """The deadline bounds lock acquisition; a losing waiter must not reset the worker."""
    scripts = {"MainThread": [0.0, 0.1], "holder": [1.0, 1.1]}
    late = [4.4]

    def clock():
        name = threading.current_thread().name
        values = scripts.setdefault(name, [])
        return values.pop(0) if values else late[0]

    monkeypatch.setattr(runtime, "clock", clock)

    gate = threading.Event()
    wrote = threading.Event()
    proc = FakeProcess()
    original_write = proc.write_line

    def tracked_write(data):
        original_write(data)
        wrote.set()

    proc.write_line = tracked_write
    spawner.next_processes.append(proc)
    bridge = runtime.get_default_bridge()
    payload = _blind_payload(signed_token)

    assert bridge(payload, timeout=5.0)["ok"] is True
    proc.block_on_read = gate
    wrote.clear()

    holder_errors = []

    def holder():
        try:
            bridge(payload, timeout=5.0)
        except BaseException as exc:
            holder_errors.append(exc)

    thread = threading.Thread(target=holder, name="holder", daemon=True)
    thread.start()
    assert wrote.wait(3), "holder never acquired the bridge lock"
    writes_before = len(proc.written)

    # The waiter's deadline is now in the past relative to its lock-wait check.
    scripts["MainThread"].append(4.0)
    late[0] = 6.0
    with pytest.raises(NodeBridgeError) as caught:
        bridge(payload, timeout=1.0)
    late[0] = 4.4

    assert len(str(caught.value)) <= 300
    assert len(proc.written) == writes_before, "the expired waiter retried or wrote to the pipe"
    assert proc.close_count == 0, "lock-wait expiry reset a worker it never contacted"
    assert proc.terminate_count == proc.kill_count == proc.wait_count == 0
    assert len(proc.read_timeouts) == 2, "the expired waiter performed a pipe read"

    gate.set()
    thread.join(3)
    assert holder_errors == []
    assert len(proc.written) == writes_before, "the waiter retried after the gate was released"


def test_lock_wait_consumes_the_single_deadline_budget_behaviour6(spawner, runtime, monkeypatch):
    """Behaviour 6: lock wait is charged to the SAME clock()+timeout budget as
    the read.  A deadline recomputed after lock acquisition would read with the
    full timeout (7.0) instead of the remaining budget (7 - 2 = 5.0).
    """
    now = [0.0]
    waiter_deadline_set = threading.Event()

    def clock():
        if threading.current_thread().name == "waiter":
            waiter_deadline_set.set()
        return now[0]  # pure reader: extra calls never shift the clock value

    monkeypatch.setattr(runtime, "clock", clock)

    gate = threading.Event()
    holder_wrote = threading.Event()
    proc = FakeProcess()
    original_write = proc.write_line
    original_read = proc.read_line
    reads = []

    def tracked_write(data):
        original_write(data)
        holder_wrote.set()

    def tracked_read(timeout):
        reads.append((threading.current_thread().name, timeout))
        return original_read(timeout)

    proc.write_line = tracked_write
    proc.read_line = tracked_read
    spawner.next_processes.append(proc)
    bridge = runtime.get_default_bridge()
    payload = _blind_payload("A" * 40)

    # Establish the worker and a successful baseline op while now == 0.
    assert bridge(payload, timeout=7)["ok"] is True
    reads.clear()
    holder_wrote.clear()

    # The holder occupies the worker lock while blocked inside its read.
    proc.block_on_read = gate
    holder_box = {}

    def holder():
        try:
            holder_box["result"] = bridge(payload, timeout=7)
        except BaseException as exc:
            holder_box["error"] = exc

    holder_thread = threading.Thread(target=holder, name="holder", daemon=True)
    holder_thread.start()
    assert holder_wrote.wait(3), "holder never acquired the worker lock"

    # The waiter fixes its deadline via clock() at now == 0, then blocks on the
    # lock the holder is still holding.
    waiter_box = {}

    def waiter():
        try:
            waiter_box["result"] = bridge(payload, timeout=7)
        except BaseException as exc:
            waiter_box["error"] = exc

    waiter_thread = threading.Thread(target=waiter, name="waiter", daemon=True)
    waiter_thread.start()
    assert waiter_deadline_set.wait(3), "waiter never established its clock()+timeout deadline"
    assert now[0] == 0.0, "the waiter's deadline was not established before the clock advanced"

    # Two seconds pass while the waiter is stuck behind the holder's lock.
    now[0] = 2.0
    gate.set()
    holder_thread.join(3)
    waiter_thread.join(3)

    assert not holder_thread.is_alive() and not waiter_thread.is_alive(), "a bridge op did not finish"
    assert "error" not in holder_box, holder_box
    assert "error" not in waiter_box, waiter_box
    assert holder_box["result"]["ok"] is True
    assert waiter_box["result"]["ok"] is True, "the waiter did not complete its op"

    waiter_reads = [timeout for name, timeout in reads if name == "waiter"]
    assert waiter_reads, "the waiter never read from the worker"
    assert waiter_reads[-1] == 5.0, (
        "lock wait was not charged to the single deadline: "
        f"expected remaining budget 7 - 2 = 5.0, got {waiter_reads[-1]}"
    )
    assert proc.close_count == 0, "the successful worker was torn down"
    assert proc.terminate_count == proc.kill_count == proc.wait_count == 0
    assert len(spawner.created) == 1, "the op reset and respawned the worker"


def test_default_path_uses_one_deadline_for_reads_and_original_timeout_for_post(
    signed_token, spawner, post_spy, runtime, monkeypatch,
):
    # The clock advances NON-uniformly: a hardcoded per-op read timeout cannot
    # reproduce the four different remaining times below.
    now = [0.0]
    write_now = [2.0, 6.0, 9.0, 13.0]
    reads = []

    def clock():
        return now[0]

    monkeypatch.setattr(runtime, "clock", clock)

    proc = FakeProcess()
    original_write = proc.write_line
    original_read = proc.read_line

    def write_with_clock(data):
        now[0] = write_now[len(proc.written)]
        original_write(data)

    def read_with_clock(timeout):
        reads.append((timeout, now[0]))
        return original_read(timeout)

    proc.write_line = write_with_clock
    proc.read_line = read_with_clock
    spawner.next_processes.append(proc)

    # One POST per token: two tokens produce two POSTs and four bridge reads.
    assert decrypt_token(signed_token, http_post=post_spy, timeout=7) == URL
    assert decrypt_token(signed_token, http_post=post_spy, timeout=7) == URL

    assert len(post_spy) == 2
    assert [timeout for _, _, timeout in post_spy] == [7, 7]

    # Each bridge op sets deadline = (clock at op start) + timeout and reads with
    # deadline - (clock at read).  Op starts were 0, 2, 6, 9; reads at 2, 6, 9, 13.
    assert [timeout for timeout, _ in reads] == [5.0, 3.0, 4.0, 3.0]
    assert [at for _, at in reads] == write_now
    assert reads[0][0] > reads[1][0] and reads[2][0] > reads[3][0], (
        "the per-op deadline did not shrink as the clock advanced"
    )


# ---------- B7: bounded write/read failures reset the worker ----------


@pytest.mark.parametrize("mode", [
    "eof", "invalid_json", "non_object_json", "ok_false",
    "long_ok_false", "read_timeout", "write_timeout",
])
def test_transport_failure_raises_bounded_error_kills_worker_and_restarts(
    mode, signed_token, spawner, post_spy,
):
    kwargs = {}
    if mode == "eof":
        kwargs["replies"] = [b""]
    elif mode == "invalid_json":
        kwargs["replies"] = [b"not json\n"]
    elif mode == "non_object_json":
        kwargs["replies"] = [b"[1,2,3]\n"]
    elif mode == "ok_false":
        kwargs["replies"] = [b'{"ok":false,"error":"worker refused"}\n']
    elif mode == "long_ok_false":
        # A recognisable leading marker plus filler: truncation must keep the
        # head of the original error, not replace it with arbitrary text.
        kwargs["replies"] = [json.dumps(
            {"ok": False, "error": "LEADING_MARKER:" + "x" * 1000}
        ).encode() + b"\n"]
    elif mode == "read_timeout":
        kwargs["read_error"] = TimeoutError("select timed out")
    elif mode == "write_timeout":
        kwargs["write_error"] = TimeoutError("write timed out")

    first = FakeProcess(**kwargs)
    spawner.next_processes.extend([first, FakeProcess()])

    with pytest.raises(NodeBridgeError) as caught:
        decrypt_token(signed_token, http_post=post_spy)

    message = str(caught.value)
    assert len(message) <= 300
    if mode == "ok_false":
        assert "worker refused" in message
    if mode == "long_ok_false":
        assert "LEADING_MARKER:" in message, "truncation discarded the leading error text"
        assert "x" * 1000 not in message
    assert first.close_count >= 1, "the failed worker was not killed/reset"
    assert len(first.written) == 1, "the failed op was retried"
    assert len(post_spy) == 0

    assert decrypt_token(signed_token, http_post=post_spy) == URL
    assert len(spawner.created) == 2, "the next call did not start a fresh worker"
    assert len(post_spy) == 1


# ---------- B8: conservative non-POSIX fallback ----------


def test_missing_fork_hooks_falls_back_to_one_shot_default_bridge(
    signed_token, spawner, runtime, post_spy, monkeypatch,
):
    calls = []

    def one_shot(payload, *, timeout):
        calls.append((payload["op"], timeout))
        return _fake_bridge(payload)

    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", one_shot)
    monkeypatch.setattr(runtime, "_register_at_fork", None)  # fork hooks unavailable

    assert decrypt_token(signed_token, http_post=post_spy, timeout=7) == URL
    assert calls == [("blind", 7), ("finalize", 7)]
    assert spawner.created == [], "fallback path started a persistent worker"


def test_spawn_failure_is_node_bridge_error_not_masked_by_fallback(
    signed_token, runtime, post_spy, monkeypatch,
):
    def broken_factory(path):
        raise OSError("node missing")

    monkeypatch.setattr(runtime, "_new_process", broken_factory)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)

    with pytest.raises(NodeBridgeError, match="node missing"):
        decrypt_token(signed_token, http_post=post_spy)
    assert post_spy == []


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_real_default_bridge_answers_a_plain_blind_payload(monkeypatch):
    """Direct exercise of the real one-shot fallback (local Node, no network).

    The payload dict carries no trailing newline of any kind; the one-shot path
    must frame and read the reply itself.  No file bytes are pinned here.
    """
    # This single test deliberately uses the real local subprocess; every
    # other test in this module stays behind the autouse Popen fence.
    monkeypatch.setattr(subprocess, "Popen", _REAL_POPEN)
    info = base64.b64encode(
        json.dumps({"d": "urlkey", "sid": "A" * 40}, separators=(",", ":")).encode()
    ).decode()
    payload = {
        "op": "blind",
        "publicKeyB64": decrypt_pkg._api.POPRF_PUBLIC_KEY_B64,
        "inputsB64": [base64.b64encode(b"3").decode()],
        "infoB64": info,
    }

    reply = decrypt_pkg._api.default_bridge(payload, timeout=10)

    assert reply["ok"] is True
    assert isinstance(reply["states"], list) and reply["states"]
    assert isinstance(reply["blindedMessages"], list) and reply["blindedMessages"]
    assert all(
        isinstance(value, str) and value
        for value in reply["states"] + reply["blindedMessages"]
    )


# ---------- B9: post-fork reset (PID check and after_in_child hook) ----------


def test_pid_change_drops_inherited_worker_without_signals_and_spawns_lazily(
    signed_token, spawner, runtime, post_spy, monkeypatch,
):
    gate = threading.Event()
    wrote = threading.Event()
    parent_proc = FakeProcess()
    original_write = parent_proc.write_line

    def tracked_write(data):
        original_write(data)
        wrote.set()

    parent_proc.write_line = tracked_write
    spawner.next_processes.append(parent_proc)

    assert decrypt_token(signed_token, http_post=post_spy) == URL
    parent_proc.block_on_read = gate
    wrote.clear()

    holder_errors = []

    def holder():
        try:
            return decrypt_token(signed_token, http_post=post_spy)
        except BaseException as exc:
            holder_errors.append(exc)
            return None

    thread = threading.Thread(target=holder, name="holder", daemon=True)
    thread.start()
    assert wrote.wait(3), "holder never acquired the inherited lock"

    monkeypatch.setattr(runtime, "getpid", lambda: os.getpid() + 1000)
    child_box = {}
    child_done = threading.Event()

    def child():
        try:
            child_box["value"] = decrypt_token(signed_token, http_post=post_spy)
        except BaseException as exc:
            child_box["error"] = exc
        finally:
            child_done.set()

    child_thread = threading.Thread(target=child, name="child", daemon=True)
    child_thread.start()
    assert child_done.wait(2), "child blocked on the inherited lock instead of a fresh one"

    gate.set()
    thread.join(3)
    child_thread.join(3)

    assert holder_errors == []
    assert "error" not in child_box, child_box
    assert child_box["value"] == URL
    # Three successful calls: warm-up, holder and child — one POST per token.
    assert len(post_spy) == 3
    assert len(spawner.created) == 2, "child did not start its own worker"
    assert spawner.created[1] is not parent_proc
    assert parent_proc.close_count == 0
    assert parent_proc.terminate_count == 0
    assert parent_proc.kill_count == 0
    assert parent_proc.wait_count == 0


def test_after_in_child_hook_drops_inherited_worker_eagerly(
    signed_token, spawner, runtime, post_spy, monkeypatch,
):
    # NOTE: the contract-listed ``_api_runtime._register_at_fork`` seam cannot
    # be patched for this test: ``importlib.reload`` rebinds every module-level
    # name, including that wrapper, before its registration call runs, so a
    # patched wrapper is discarded and captures no hook.  Patching the
    # stdlib boundary it delegates to (``os.register_at_fork``) does survive.
    hooks = []

    def record_register(**kwargs):
        hook = kwargs.get("after_in_child")
        if hook is not None:
            hooks.append(hook)

    monkeypatch.setattr(os, "register_at_fork", record_register)
    saved_register_at_fork = runtime._register_at_fork
    # Reload so the hook registration goes through the patched boundary.
    reloaded = importlib.reload(runtime)
    try:
        monkeypatch.setattr(reloaded, "_new_process", spawner)  # reload restores the real factory
        assert hooks and callable(hooks[0]), "no after_in_child hook was registered"

        first = FakeProcess()
        spawner.next_processes.append(first)
        assert decrypt_token(signed_token, http_post=post_spy) == URL

        monkeypatch.setattr(reloaded, "getpid", lambda: os.getpid() + 2000)
        before = reloaded.get_default_bridge()
        hooks[0]()

        # No decrypt_token yet: the hook itself must have dropped the worker.
        assert first.close_count == 0
        assert first.terminate_count == first.kill_count == first.wait_count == 0
        assert len(spawner.created) == 1, "child worker was started before first use"

        # Observe the dropped worker reference WITHOUT a decrypt_token: with the
        # owning PID restored, close() can only tear down a still-held worker.  A
        # no-op hook leaves the inherited worker attached and fails this assertion.
        monkeypatch.setattr(reloaded, "getpid", lambda: os.getpid())
        before.close()
        assert first.close_count == 0, "hook kept the inherited worker reference"
        assert first.terminate_count == first.kill_count == first.wait_count == 0

        monkeypatch.setattr(reloaded, "getpid", lambda: os.getpid() + 2000)
        assert decrypt_token(signed_token, http_post=post_spy) == URL
        assert len(spawner.created) == 2, "child did not start its own worker lazily"
    finally:
        # importlib.reload rebinds module-level names, including
        # _register_at_fork.  Restore the pre-reload value explicitly so the
        # test-local recorder cannot leak into later tests.
        reloaded._register_at_fork = saved_register_at_fork

    # Explicit leak check: no recorder mock survives into the next test.
    assert reloaded._register_at_fork is saved_register_at_fork, "recorder leaked from the hook test"


# ---------- B10: inherited teardown is a no-op in the child ----------


def test_child_close_and_shutdown_leave_inherited_worker_untouched(
    signed_token, spawner, runtime, monkeypatch,
):
    first = FakeProcess()
    spawner.next_processes.append(first)
    bridge = runtime.get_default_bridge()
    assert bridge(_blind_payload(signed_token), timeout=5.0)["ok"] is True

    monkeypatch.setattr(runtime, "getpid", lambda: os.getpid() + 3000)
    bridge.close()
    runtime.shutdown()

    assert first.close_count == 0, "child closed the parent's pipe"
    assert first.terminate_count == 0
    assert first.kill_count == 0
    assert first.wait_count == 0
    assert len(spawner.created) == 1

    # Owning-process counterpart: the same two operations MUST tear down a
    # worker owned by the current PID.  Unconditional no-ops fail here.
    monkeypatch.setattr(runtime, "getpid", lambda: os.getpid())
    owned_by_close = FakeProcess()
    spawner.next_processes.append(owned_by_close)
    bridge = runtime.get_default_bridge()
    assert bridge(_blind_payload(signed_token), timeout=5.0)["ok"] is True
    assert len(spawner.created) == 2
    bridge.close()
    assert owned_by_close.close_count >= 1, "owner close() did not tear down its worker"

    owned_by_shutdown = FakeProcess()
    spawner.next_processes.append(owned_by_shutdown)
    runtime.shutdown()  # close() retired the old bridge; get a fresh one
    bridge = runtime.get_default_bridge()
    assert bridge(_blind_payload(signed_token), timeout=5.0)["ok"] is True
    assert len(spawner.created) == 3
    runtime.shutdown()
    assert owned_by_shutdown.close_count >= 1, "owner shutdown() did not tear down its worker"


# ---------- B11: CLI unchanged and independent of the API singleton ----------


def test_cli_keeps_its_own_pool_and_never_uses_the_api_default_singleton(
    signed_token, runtime, spawner, monkeypatch, capsys,
):
    cli_rt = importlib.import_module("brave_url_decloak.decrypt._cli_runtime")
    # Distinct tokens/plaintexts: completion-order output cannot pass the
    # input-order assertion below.
    signer = Ed25519PrivateKey.generate()
    tokens = []
    expected_urls = []
    for index in range(12):
        plaintext = f"example.com/path-{index}".encode()
        token, public_b64 = _make_signed_token(private=signer, plaintext=plaintext)
        tokens.append(token)
        expected_urls.append("https://" + plaintext.decode())
    assert len(set(tokens)) == 12 and len(set(expected_urls)) == 12
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)

    cli_processes = []

    def cli_spawn(path):
        proc = FakeProcess()
        cli_processes.append(proc)
        return proc

    pools = []

    def make_pool(workers):
        pools.append(workers)
        return ThreadPoolExecutor(max_workers=workers)

    monkeypatch.setattr(cli_rt, "_new_process", cli_spawn)
    monkeypatch.setattr(cli_rt, "_make_pool", make_pool)
    monkeypatch.setattr(
        decrypt_pkg._api, "default_http_post",
        lambda url, payload, timeout: dict(DERIVATION_REPLY),
    )
    default_calls = []

    def default_factory(timeout):
        default_calls.append(timeout)
        return _forbidden

    monkeypatch.setattr(decrypt_pkg._api, "_default_bridge_call", default_factory)

    assert decrypt_cli.main(tokens) == 0
    captured = capsys.readouterr()
    assert captured.out.splitlines() == [
        f"{index}. {expected_urls[index - 1]}" for index in range(1, 13)
    ]
    assert captured.err == ""
    assert pools == [8], "CLI pool is not min(n, 8)"
    assert len(cli_processes) == 1, "CLI did not use one worker per run"
    assert Counter(json.loads(line)["op"] for line in cli_processes[0].written) == {
        "blind": 12, "finalize": 12,
    }
    assert default_calls == [], "CLI used the API default singleton"
    assert spawner.created == [], "CLI spawned an API worker"

    assert decrypt_cli.main(["-h"]) == 0
    assert decrypt_cli.main(["--help"]) == 0
    assert decrypt_cli.main([]) == 2
    assert "usage: brave-decrypt" in capsys.readouterr().err


# ---------- warm vs cold: relationship, not absolute timing ----------


def test_warm_path_saves_worker_start_only_and_keeps_http_interval(
    signed_token, spawner, post_spy, runtime,
):
    runtime.shutdown()
    for _ in range(3):
        assert decrypt_token(signed_token, http_post=post_spy) == URL
    cold_spawns = len(spawner.created)
    cold_posts = list(post_spy)
    post_spy.clear()

    for _ in range(3):
        assert decrypt_token(signed_token, http_post=post_spy) == URL
    warm_spawns = len(spawner.created) - cold_spawns
    warm_posts = list(post_spy)

    assert cold_spawns == 1
    assert warm_spawns == 0
    assert len(cold_posts) == len(warm_posts) == 3

    # The POST workload is identical in both phases -- one POST per token with
    # the same payload and the caller's original timeout.  Only the worker
    # startup was saved on the warm path.  No wall-clock delta is asserted:
    # that would measure the injected spy's own sleep, not the code under test.
    assert cold_posts == warm_posts
    assert all(
        payload == _expected_post_payload(signed_token) for _, payload, _ in cold_posts
    )
    assert [timeout for _, _, timeout in cold_posts] == [30.0] * 3
    assert [timeout for _, _, timeout in warm_posts] == [30.0] * 3


# ---------- B12: direct fork-reset seam on the returned bridge ----------


def test_bridge_reset_after_fork_seam_drops_worker_without_teardown_and_respawns_lazily(
    spawner, runtime,
):
    first = FakeProcess()
    spawner.next_processes.append(first)
    bridge = runtime.get_default_bridge()
    payload = _blind_payload("A" * 40)
    assert bridge(payload, timeout=7)["ok"] is True
    assert len(spawner.created) == 1

    bridge.reset_after_fork()

    assert first.close_count == 0, "reset_after_fork closed the inherited worker"
    assert first.terminate_count == 0
    assert first.kill_count == 0
    assert first.wait_count == 0
    assert len(spawner.created) == 1, "reset_after_fork spawned eagerly"

    assert bridge(payload, timeout=7)["ok"] is True
    assert len(spawner.created) == 2, "fresh worker was not spawned lazily after reset"
    assert spawner.created[1] is not first
