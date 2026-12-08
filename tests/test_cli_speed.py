"""Executable specification for CONTRACT.cli-speed.md (CLI-only speed).

Authored from the frozen contract only; no file under src/ was opened.
The private runtime module is imported lazily in a fixture so that a missing
module is reported per test (red) rather than breaking collection.
"""

from __future__ import annotations

import atexit
import base64
import hashlib
import importlib
import json
import os
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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
)
from brave_url_decloak.decrypt import cli as decrypt_cli

DECRYPT_ERROR = getattr(decrypt_pkg, "DecryptError", None) or decrypt_pkg._api.DecryptError

DOMAIN = b"urlcloak-ct-v1"
KEY = bytes(range(32))


@pytest.fixture
def rt():
    """The new private runtime module (missing before implementation)."""
    return importlib.import_module("brave_url_decloak.decrypt._cli_runtime")


# ---------- contract-derived fakes (external boundaries only) ----------


class ScriptedProcess:
    """In-memory stand-in for one `node poprf_bridge.mjs` pipe process."""

    def __init__(self, replies=()):
        self.replies = list(replies)
        self.written: list[bytes] = []
        self.read_timeouts: list[float] = []
        self.close_count = 0

    def write_line(self, data: bytes) -> None:
        self.written.append(bytes(data))

    def read_line(self, timeout: float) -> bytes:
        self.read_timeouts.append(timeout)
        if not self.replies:
            return b""
        nxt = self.replies.pop(0)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    def close(self) -> None:
        self.close_count += 1


class EchoProcess(ScriptedProcess):
    """Worker that answers every request with a well-formed ok reply line."""

    def read_line(self, timeout: float) -> bytes:
        self.read_timeouts.append(timeout)
        return b'{"ok":true}\n'


class ApiProcess(ScriptedProcess):
    """Answers real _api blind/finalize payloads with contract-shaped replies."""

    def __init__(self):
        super().__init__()
        self._blind_count = 0  # the bridge lock serialises requests on one worker

    def read_line(self, timeout: float) -> bytes:
        self.read_timeouts.append(timeout)
        payload = json.loads(self.written[-1])
        reply = _fake_bridge(payload)
        if payload["op"] == "blind":
            self._blind_count += 1
            # A distinct state per blind request; a constant/fabricated state fails.
            reply["states"] = [
                base64.b64encode(f"echo-{self._blind_count}".encode()).decode()
            ]
        return json.dumps(reply).encode() + b"\n"


class GuardProcess(EchoProcess):
    """Detects two requests in flight on one pipe at the same time."""

    def __init__(self):
        super().__init__()
        self._guard = threading.Lock()
        self._busy = False
        self.interleaved: list[str] = []

    def write_line(self, data: bytes) -> None:
        with self._guard:
            if self._busy:
                self.interleaved.append("second write while first read in flight")
            self._busy = True
        super().write_line(data)

    def read_line(self, timeout: float) -> bytes:
        time.sleep(0.01)
        with self._guard:
            if not self._busy:
                self.interleaved.append("read without a matching write")
            self._busy = False
        return b'{"ok":true}\n'


class RecordingPool:
    """The contract's _make_pool seam, recording executor shutdown."""

    def __init__(self, max_workers: int):
        self.max_workers = max_workers
        self.shutdown_calls = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.shutdown()

    def map(self, fn, items):
        return [fn(item) for item in items]

    def shutdown(self, wait=True):
        self.shutdown_calls += 1


class RecordingFile:
    """A real pipe endpoint that records close() calls."""

    def __init__(self, fileobj):
        self._file = fileobj
        self.close_count = 0

    def write(self, data):
        return self._file.write(data)

    def flush(self):
        return self._file.flush()

    def read(self, *args):
        return self._file.read(*args)

    def fileno(self):
        return self._file.fileno()

    def close(self):
        self.close_count += 1
        self._file.close()

    @property
    def closed(self):
        return self._file.closed

    def __getattr__(self, name):
        return getattr(self._file, name)


class PipePopen:
    """Popen double over real os.pipe fds; stdout may be pre-filled."""

    def __init__(self, *args, reply=b'{"ok":true}\n', **kwargs):
        self.args = args
        self.kwargs = kwargs
        self._stdin_r, stdin_w = os.pipe()
        stdout_r, self._stdout_w = os.pipe()
        self.stdin = RecordingFile(os.fdopen(stdin_w, "wb", buffering=0))
        self.stdout = RecordingFile(os.fdopen(stdout_r, "rb", buffering=0))
        if reply:
            os.write(self._stdout_w, reply)
        self.stderr = kwargs.get("stderr")
        self.pid = 424242
        self.returncode = None
        self.terminate_count = 0
        self.kill_count = 0
        self.wait_count = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.wait_count += 1
        if timeout is not None and self.returncode is None:
            raise subprocess.TimeoutExpired("node", timeout)
        return self.returncode

    def terminate(self):
        self.terminate_count += 1
        self.returncode = -15

    def kill(self):
        self.kill_count += 1
        self.returncode = -9

    def cleanup(self):
        for name in ("_stdin_r", "_stdout_w"):
            fd = getattr(self, name)
            if fd < 0:
                continue
            try:
                os.close(fd)
            except OSError:
                pass
            setattr(self, name, -1)


@pytest.fixture
def pipe_doubles(rt, monkeypatch):
    """A real os.pipe transport reached through the contract's _new_process seam."""
    created: list[PipePopen] = []
    config = {"reply": b'{"ok":true}\n'}
    unset = object()

    def popen(*args, **kwargs):
        double = PipePopen(*args, reply=config["reply"], **kwargs)
        created.append(double)
        return double

    monkeypatch.setattr(subprocess, "Popen", popen)

    def new_process(reply=unset):
        if reply is not unset:
            config["reply"] = reply  # None means: never write a reply line
        return rt._new_process(Path("poprf_bridge.mjs"))

    yield new_process, created
    for double in created:
        double.cleanup()


def _bounded_call(fn, seconds=3.0):
    """Run fn on a daemon thread: a missing select fails instead of hanging."""
    box = {}

    def target():
        try:
            box["value"] = fn()
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    return not thread.is_alive(), box


def _factory_of(processes):
    started: list[ScriptedProcess] = []
    iterator = iter(processes)

    def factory(path):
        proc = next(iterator)
        started.append(proc)
        return proc

    return factory, started


def _pool_seam(monkeypatch, rt, seen=None):
    """Use the contract's thread-pool seam with stdlib as the reference pool."""

    def make_pool(workers):
        if seen is not None:
            seen.append(workers)
        return ThreadPoolExecutor(max_workers=workers)

    monkeypatch.setattr(rt, "_make_pool", make_pool)


def _forbidden(*args, **kwargs):
    raise AssertionError("Node process/pool created on a path that must not create one")


def _make_signed_token(private=None):
    """A valid token, built locally (same contract inputs as the existing suite)."""
    private = private if private is not None else Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    iv = bytes(range(12, 24))
    ciphertext = AESGCM(KEY).encrypt(iv, b"example.com/path", None)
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
        private,
    )


def _state_for(payload):
    """Payload-derived state so a worker that hardcodes states cannot pass."""
    return base64.b64encode(("echo:" + payload["infoB64"]).encode()).decode()


def _strings_in(value):
    """All string leaves in a JSON payload (no private field-name coupling)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings_in(item)


def _fake_bridge(payload):
    if payload["op"] == "blind":
        return {
            "ok": True,
            "states": [_state_for(payload)],
            "blindedMessages": ["YmxpbmRlZA=="],
        }
    return {"ok": True, "outputs": [base64.b64encode(KEY + b"\xbb" * 32).decode()]}


# ---------- CliRuntime / pool: behaviours 3, 4, 5, 7, 10 ----------


def test_map_items_returns_input_order_under_out_of_order_completion(rt, monkeypatch):
    seen: list[int] = []
    _pool_seam(monkeypatch, rt, seen)
    runtime = rt.CliRuntime(bridge=rt.PersistentBridge(process_factory=lambda path: EchoProcess()))
    all_started = threading.Barrier(3, timeout=5)
    b_done = threading.Event()
    c_done = threading.Event()
    calls: list[str] = []

    def work(item):
        calls.append(item)  # a fake that fabricates results cannot produce this log
        all_started.wait()
        if item == "a":
            assert c_done.wait(5)  # first input finishes last
        elif item == "c":
            assert b_done.wait(5)
            c_done.set()
        else:
            b_done.set()
        return True, item + "-done"

    results = runtime.map_items(work, ["a", "b", "c"])

    assert sorted(calls) == ["a", "b", "c"]
    assert seen == [3]
    assert results == [(True, "a-done"), (True, "b-done"), (True, "c-done")]


@pytest.mark.parametrize("count,expected", [(1, 1), (3, 3), (12, 8)])
def test_map_items_creates_min_of_item_count_and_max_workers(rt, monkeypatch, count, expected):
    seen: list[int] = []
    _pool_seam(monkeypatch, rt, seen)
    runtime = rt.CliRuntime(bridge=rt.PersistentBridge(process_factory=lambda path: EchoProcess()))
    items = [str(i) for i in range(count)]
    all_started = threading.Event()
    calls: list[str] = []
    guard = threading.Lock()

    def work(item):
        with guard:
            calls.append(item)
            if len(calls) == expected:
                all_started.set()
        # Serial execution on the caller thread never reaches `expected` in flight.
        assert all_started.wait(2), f"only {len(calls)} of {expected} workers ran concurrently"
        return True, item

    results = runtime.map_items(work, items)

    assert results == [(True, item) for item in items]
    assert seen == [expected]


@pytest.mark.parametrize("error_cls", [
    InvalidCloakDataError, NodeBridgeError, DerivationServiceError, PoprfRejectedError,
])
def test_work_item_preserves_decrypt_error_as_is(rt, monkeypatch, error_cls):
    sentinel = error_cls("bad token")

    def boom(item):
        raise sentinel

    monkeypatch.setattr(decrypt_cli, "decrypt_token", boom)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)

    assert decrypt_cli._work_item("tok", object()) == (False, sentinel)


@pytest.mark.parametrize("exc_type", [RuntimeError, TypeError, ValueError])
def test_map_items_wraps_unexpected_exception_as_decrypt_error(rt, monkeypatch, exc_type):
    _pool_seam(monkeypatch, rt)
    runtime = rt.CliRuntime(bridge=rt.PersistentBridge(process_factory=lambda path: EchoProcess()))

    def work(item):
        if item == "bad":
            raise exc_type("boom")
        return True, item

    results = runtime.map_items(work, ["a", "bad", "c"])

    assert [ok for ok, _ in results] == [True, False, True]
    failure = results[1][1]
    assert isinstance(failure, DECRYPT_ERROR)
    assert "unexpected CLI failure" in str(failure)
    assert "boom" in str(failure)
    assert [value for ok, value in results if ok] == ["a", "c"]


def test_lock_serializes_concurrent_requests_on_one_bridge(rt):
    proc = GuardProcess()
    bridge = rt.PersistentBridge(process_factory=lambda path: proc)

    def call(index):
        try:
            bridge({"op": "blind", "index": index})
            return None
        except Exception as exc:  # reported through the assertion below
            return exc

    with ThreadPoolExecutor(max_workers=4) as pool:
        errors = list(pool.map(call, range(8)))

    assert errors == [None] * 8
    assert proc.interleaved == []
    assert len(proc.written) == 8


def test_lock_is_released_between_bridge_requests(rt, monkeypatch):
    _pool_seam(monkeypatch, rt)
    bridge = rt.PersistentBridge(process_factory=lambda path: EchoProcess())
    runtime = rt.CliRuntime(bridge=bridge)
    slow_started = threading.Event()
    other_done = threading.Event()

    def work(item):
        if item == "slow":
            bridge({"op": "blind"})
            slow_started.set()
            if not other_done.wait(3):
                return False, AssertionError("other item blocked behind the bridge lock")
            bridge({"op": "finalize"})
            return True, "slow"
        if not slow_started.wait(3):
            return False, AssertionError("slow item never started")
        bridge({"op": "blind"})
        other_done.set()
        return True, "fast"

    results = runtime.map_items(work, ["slow", "fast"])

    assert [ok for ok, _ in results] == [True, True], results
    assert [value for _, value in results] == ["slow", "fast"]


def test_cli_runtime_context_manager_closes_its_bridge(rt, monkeypatch):
    closed: list[int] = []
    pools: list[RecordingPool] = []

    class RecordingBridge:
        def close(self):
            closed.append(1)

    def make_pool(workers):
        pool = RecordingPool(workers)
        pools.append(pool)
        return pool

    monkeypatch.setattr(rt, "_make_pool", make_pool)
    bridge = RecordingBridge()
    with rt.CliRuntime(bridge=bridge) as runtime:
        assert runtime.bridge is bridge
        assert closed == []
        assert runtime.map_items(lambda item: (True, item), ["a", "b"]) == [
            (True, "a"), (True, "b"),
        ]
    assert closed == [1]
    assert len(pools) == 1
    assert pools[0].shutdown_calls >= 1


# ---------- PersistentBridge: behaviours 6, 8, 9, 10 ----------


def test_persistent_bridge_starts_one_process_lazily_and_reuses_it(rt):
    proc = ScriptedProcess([
        b'{"ok":true,"state":"round-trip"}\n',
        b'{"ok":true}\n',
    ])
    factory, started = _factory_of([proc])
    bridge = rt.PersistentBridge(process_factory=factory)

    assert started == []  # lazily started
    assert bridge({"op": "blind"}) == {"ok": True, "state": "round-trip"}
    assert bridge({"op": "finalize"}) == {"ok": True}

    assert len(started) == 1  # one process reused for both requests
    assert [json.loads(line)["op"] for line in proc.written] == ["blind", "finalize"]
    assert len(proc.read_timeouts) == 2  # one read per complete reply line


def test_real_pipe_accumulates_a_reply_line_written_in_two_chunks(rt, pipe_doubles):
    new_process, created = pipe_doubles
    head = b'{"ok":true,"sta'
    tail = b'te":"round-trip"}\n'
    proc = new_process(reply=head)  # first chunk already in the real stdout pipe
    double = created[0]

    def write_tail():
        time.sleep(0.05)
        os.write(double._stdout_w, tail)

    feeder = threading.Thread(target=write_tail, daemon=True)
    feeder.start()
    bridge = rt.PersistentBridge(timeout=2.0, process_factory=lambda path: proc)

    assert bridge({"op": "blind"}) == {"ok": True, "state": "round-trip"}
    feeder.join(2)


def test_persistent_bridge_forwards_timeout_to_every_pipe_read(rt, pipe_doubles):
    proc = EchoProcess()
    bridge = rt.PersistentBridge(timeout=2.5, process_factory=lambda path: proc)

    bridge({"op": "blind"})
    bridge({"op": "finalize"})

    assert proc.read_timeouts == [2.5, 2.5]

    # Real os.pipe, never written: select must bound the wait (contract line 69).
    new_process, _created = pipe_doubles
    real = new_process(reply=None)
    real_bridge = rt.PersistentBridge(timeout=0.05, process_factory=lambda path: real)
    finished, box = _bounded_call(lambda: real_bridge({"op": "blind"}))
    assert finished, "read on a never-written pipe did not time out"
    assert isinstance(box.get("error"), NodeBridgeError), box


def test_persistent_bridge_close_is_idempotent_and_blocks_later_calls(rt, pipe_doubles):
    new_process, created = pipe_doubles
    proc = new_process()
    bridge = rt.PersistentBridge(process_factory=lambda path: proc)
    assert bridge({"op": "blind"}) == {"ok": True}

    bridge.close()
    bridge.close()

    double = created[0]
    assert double.stdin.close_count == 1
    assert double.stdout.close_count == 1
    assert 1 <= double.terminate_count + double.kill_count <= 2
    assert getattr(double.stderr, "closed", False) is True
    assert len(created) == 1
    with pytest.raises(NodeBridgeError):
        bridge({"op": "blind"})


def test_persistent_bridge_registers_atexit_cleanup(rt, monkeypatch, pipe_doubles):
    registered: list[object] = []
    monkeypatch.setattr(atexit, "register", registered.append)
    # Re-execute with the hook installed: import-time AND per-instance
    # registration are both observable, so neither timing is falsely rejected.
    importlib.reload(rt)

    new_process, created = pipe_doubles
    proc = new_process()
    bridge = rt.PersistentBridge(process_factory=lambda path: proc)
    assert bridge({"op": "blind"}) == {"ok": True}

    assert registered != []
    for cleanup in registered:
        cleanup()

    double = created[0]
    assert double.stdin.close_count >= 1
    assert double.terminate_count + double.kill_count >= 1
    with pytest.raises(NodeBridgeError):
        bridge({"op": "blind"})


@pytest.mark.parametrize("bad_reply,message", [
    (b"not json\n", None),
    (b"[1,2]\n", None),
    (b"[]\n", None),
    (b"null\n", None),
    (b'{"ok":false,"error":"worker refused blind"}\n', "worker refused blind"),
    (EOFError("stdout closed before a full reply line"), None),
])
def test_bad_reply_kills_worker_and_next_call_starts_fresh_one(rt, bad_reply, message):
    first = ScriptedProcess([bad_reply])
    rich_reply = {
        "ok": True,
        "states": ["c3RhdGU="],
        "blindedMessages": ["YmxpbmRlZA=="],
    }
    second = ScriptedProcess([json.dumps(rich_reply).encode() + b"\n"])
    factory, started = _factory_of([first, second])
    bridge = rt.PersistentBridge(process_factory=factory)

    with pytest.raises(NodeBridgeError) as caught:
        bridge({"op": "blind"})
    if message:
        assert message in str(caught.value)  # the reply's error text is used
    assert first.close_count == 1
    assert len(first.written) == 1  # no retry of the failed op

    assert bridge({"op": "blind"}) == rich_reply  # reply fields survive unchanged
    assert started == [first, second]


def test_read_timeout_kills_worker_without_retry_and_restarts(rt):
    first = ScriptedProcess([TimeoutError("select timed out")])
    second = EchoProcess()
    factory, started = _factory_of([first, second])
    bridge = rt.PersistentBridge(process_factory=factory)

    with pytest.raises(NodeBridgeError):
        bridge({"op": "blind"})

    assert first.close_count == 1
    assert len(first.written) == 1
    assert bridge({"op": "blind"}) == {"ok": True}
    assert started == [first, second]


def test_read_timeout_on_a_real_pipe_bounds_the_wait_and_restarts(rt, pipe_doubles):
    new_process, created = pipe_doubles
    first = new_process(reply=None)  # real os.pipe, never written
    second = EchoProcess()
    factory, started = _factory_of([first, second])
    bridge = rt.PersistentBridge(timeout=0.05, process_factory=factory)

    finished, box = _bounded_call(lambda: bridge({"op": "blind"}))
    assert finished, "no select: read on a never-written pipe did not time out"
    assert isinstance(box.get("error"), NodeBridgeError), box
    assert created[0].terminate_count + created[0].kill_count >= 1
    assert bridge({"op": "blind"}) == {"ok": True}
    assert started == [first, second]


@pytest.mark.parametrize("length", [100, 299, 300, 301, 1000])
def test_ok_false_error_is_bounded_and_kills_worker(rt, length):
    error = "x" * length
    reply = json.dumps({"ok": False, "error": error}).encode() + b"\n"
    proc = ScriptedProcess([reply])
    bridge = rt.PersistentBridge(process_factory=lambda path: proc)

    with pytest.raises(NodeBridgeError) as caught:
        bridge({"op": "blind"})

    message = str(caught.value)
    assert len(message) <= 300  # ceiling applies to the WHOLE message, prefix included
    if length == 100:
        assert error in message  # a short error survives in full
    if length > 300:
        assert error not in message  # a long error is truncated
    assert proc.close_count == 1
    assert len(proc.written) == 1


@pytest.mark.parametrize("spawn_error", [
    OSError("node missing"),
    subprocess.SubprocessError("cannot start node"),
])
def test_spawn_failure_becomes_per_item_node_bridge_error(rt, monkeypatch, spawn_error):
    _pool_seam(monkeypatch, rt)

    def broken_factory(path):
        raise spawn_error

    bridge = rt.PersistentBridge(process_factory=broken_factory)
    runtime = rt.CliRuntime(bridge=bridge)

    results = runtime.map_items(lambda item: bridge({"op": "blind"}), ["a", "b"])

    assert [ok for ok, _ in results] == [False, False]
    assert all(isinstance(value, NodeBridgeError) for _, value in results)
    assert all(str(spawn_error) in str(value) for _, value in results)


# ---------- cli.py wiring: behaviours 2, 3, 4, 5 ----------


@pytest.mark.parametrize("items,bare,expected", [
    (
        ["a", "b", "c"],
        lambda item: True,
        ["1. https://a.example", "2. https://b.example", "3. https://c.example"],
    ),
    (
        ["tok", "https://search.brave.com/go/v1#x"],
        lambda item: item == "tok",
        ["1. https://t-tok.example", "2. https://u-x.example"],
    ),
])
def test_cli_prints_in_input_order_when_work_finishes_out_of_order(
    rt, monkeypatch, capsys, items, bare, expected,
):
    _pool_seam(monkeypatch, rt)
    spawned: list[object] = []
    monkeypatch.setattr(rt, "_new_process", lambda *a, **k: spawned.append("node"))
    monkeypatch.setattr(subprocess, "Popen", _forbidden)
    all_started = threading.Barrier(len(items), timeout=5)
    last_done = threading.Event()

    def fake(item, kind):
        all_started.wait()
        if item == items[0]:
            assert last_done.wait(5)  # first input finishes last
        if kind == "t":
            result = "https://t-tok.example" if item == "tok" else f"https://{item}.example"
        else:
            result = "https://u-" + item.rsplit("#", 1)[-1] + ".example"
        if item == items[-1]:
            last_done.set()
        return result

    monkeypatch.setattr(decrypt_cli, "decrypt_token", lambda item: fake(item, "t"))
    monkeypatch.setattr(decrypt_cli, "decrypt_url", lambda item: fake(item, "u"))
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", bare)

    code = decrypt_cli.main(items)
    captured = capsys.readouterr()

    assert code == 0
    assert captured.out.splitlines() == expected
    assert captured.err == ""
    assert spawned == []


def test_real_api_items_use_one_node_process_and_two_bridge_calls_each(rt, monkeypatch, capsys):
    _pool_seam(monkeypatch, rt)
    tokens = []
    private = None
    for _ in range(10):
        token, public_b64, private = _make_signed_token(private)
        tokens.append(token)
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)

    posts: list[dict] = []

    def fake_post(url, payload, timeout):
        posts.append(payload)
        return {"evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y="}

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", fake_post)
    spawns: list[object] = []
    processes: list[ApiProcess] = []

    def new_process(bridge_path):
        proc = ApiProcess()
        spawns.append(bridge_path)
        processes.append(proc)
        return proc

    monkeypatch.setattr(rt, "_new_process", new_process)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)

    assert decrypt_cli.main(tokens) == 0
    captured = capsys.readouterr()
    assert len(captured.out.splitlines()) == 10
    assert captured.err == ""
    assert len(spawns) == 1
    assert len(processes[0].written) == 20
    assert [json.loads(line)["op"] for line in processes[0].written] == [
        op for _ in range(10) for op in ("blind", "finalize")
    ]
    assert len(posts) == 10

    finalize_payloads = [
        json.loads(line) for line in processes[0].written if json.loads(line)["op"] == "finalize"
    ]
    assert len(finalize_payloads) == 10
    carried = [
        text
        for payload in finalize_payloads
        for text in _strings_in(payload)
        if text.startswith("ZWNoby0")  # base64 of "echo-<n>"
    ]
    expected = [base64.b64encode(f"echo-{index}".encode()).decode() for index in range(1, 11)]
    assert sorted(carried) == sorted(expected)  # per-token state round-trip, exact values


@pytest.mark.parametrize("items,failed,expected_out,expected_err", [
    (
        ["good", "bad", "last"], "bad",
        ["1. https://good.example", "3. https://last.example"], "2. error: bad token",
    ),
    (
        ["good", "last", "bad"], "bad",
        ["1. https://good.example", "2. https://last.example"], "3. error: bad token",
    ),
])
def test_cli_continues_after_failed_item_and_exits_1(
    rt, monkeypatch, capsys, items, failed, expected_out, expected_err,
):
    _pool_seam(monkeypatch, rt)
    monkeypatch.setattr(rt, "_new_process", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)

    def fake(item):
        if item == failed:
            raise InvalidCloakDataError("bad token")
        return f"https://{item}.example"

    monkeypatch.setattr(decrypt_cli, "decrypt_token", fake)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)

    assert decrypt_cli.main(items) == 1
    captured = capsys.readouterr()
    assert captured.out.splitlines() == expected_out
    assert expected_err in captured.err


@pytest.mark.parametrize("raised,propagates", [
    (RuntimeError("kaboom"), False),
    (KeyboardInterrupt(), True),
])
def test_cli_wraps_unexpected_failure_without_traceback(
    rt, monkeypatch, capsys, raised, propagates,
):
    _pool_seam(monkeypatch, rt)
    monkeypatch.setattr(rt, "_new_process", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)

    def fake(item):
        raise raised

    monkeypatch.setattr(decrypt_cli, "decrypt_token", fake)
    monkeypatch.setattr(decrypt_cli, "_is_bare_token", lambda item: True)

    if propagates:
        with pytest.raises(KeyboardInterrupt):
            decrypt_cli.main(["x"])
        captured = capsys.readouterr()
        assert "unexpected CLI failure" not in captured.err
        assert "Traceback" not in captured.err
    else:
        assert decrypt_cli.main(["x"]) == 1
        captured = capsys.readouterr()
        assert "unexpected CLI failure" in captured.err
        assert "kaboom" in captured.err
        assert "Traceback" not in captured.err


@pytest.mark.parametrize("args,code,stream", [
    (["-h"], 0, "out"),
    (["--help"], 0, "out"),
    ([], 2, "err"),
])
def test_help_and_no_args_create_no_pool_and_no_node(rt, monkeypatch, capsys, args, code, stream):
    calls: list[object] = []
    forbidden = lambda *a, **k: calls.append((a, k))
    monkeypatch.setattr(rt, "_new_process", forbidden)
    monkeypatch.setattr(rt, "_make_pool", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)

    assert decrypt_cli.main(args) == code
    captured = capsys.readouterr()
    assert "usage: brave-decrypt" in getattr(captured, stream)
    assert calls == []


def test_invoke_decrypt_calls_single_arg_fake_without_bridge(rt):
    seen: list[str] = []

    def fake(item):
        seen.append(item)
        return "ok"

    assert decrypt_cli._invoke_decrypt(fake, "tok", object()) == "ok"
    assert seen == ["tok"]


@pytest.mark.parametrize("fn_name", ["decrypt_token", "decrypt_url"])
def test_invoke_decrypt_forwards_bridge_to_the_api_function(rt, monkeypatch, fn_name):
    token, public_b64, _ = _make_signed_token()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
    monkeypatch.setattr(
        decrypt_pkg._api, "default_http_post",
        lambda url, payload, timeout: {
            "evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y=",
        },
    )
    monkeypatch.setattr(
        decrypt_pkg._api, "default_bridge",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("bridge kwarg was not forwarded")),
    )
    ops: list[str] = []

    def spy_bridge(payload, *, timeout):
        ops.append(payload["op"])
        return _fake_bridge(payload)

    result = decrypt_cli._invoke_decrypt(getattr(decrypt_cli, fn_name), token, spy_bridge)

    assert result == "https://example.com/path"
    assert ops == ["blind", "finalize"]


@pytest.mark.parametrize("fn_name", ["decrypt_token", "decrypt_url"])
def test_invoke_decrypt_does_not_forward_bridge_to_non_api_fake(rt, monkeypatch, fn_name):
    calls: list[tuple] = []

    def two_arg_fake(item, bridge=None):
        calls.append((item, bridge))
        return "ok"

    monkeypatch.setattr(decrypt_cli, fn_name, two_arg_fake)
    sentinel = object()

    assert decrypt_cli._invoke_decrypt(getattr(decrypt_cli, fn_name), "tok", sentinel) == "ok"
    assert calls == [("tok", None)]


# ---------- JS protocol: behaviour 8 ----------


def _js_blind_payload():
    info = base64.b64encode(
        json.dumps({"d": "urlkey", "sid": "A" * 40}, separators=(",", ":")).encode()
    ).decode()
    return {
        "op": "blind",
        "publicKeyB64": decrypt_pkg._api.POPRF_PUBLIC_KEY_B64,
        "inputsB64": [base64.b64encode(b"3").decode()],
        "infoB64": info,
    }


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_bridge_replies_once_per_line_and_survives_errors():
    bridge_path = Path(decrypt_pkg._api._BRIDGE)
    proc = subprocess.Popen(
        ["node", str(bridge_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    requests = [json.dumps(_js_blind_payload()), "not json", json.dumps(_js_blind_payload())]
    data = ("\n".join(requests) + "\n").encode()  # three lines in ONE process
    out, err = proc.communicate(data, timeout=30)

    assert proc.returncode == 0, err.decode("utf-8", "replace")
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 3, out.decode("utf-8", "replace")  # one reply per line
    replies = [json.loads(line) for line in lines]
    assert replies[0].get("ok") is True, replies
    assert replies[0]["states"] and replies[0]["blindedMessages"]
    assert replies[1].get("ok") is False and replies[1]["error"], replies
    assert replies[2].get("ok") is True, replies  # still alive after the bad line
    assert replies[2]["states"] and replies[2]["blindedMessages"]


# ---------- programmatic API immutability: behaviour 1 ----------


def test_api_module_is_byte_for_byte_unchanged():
    """Hard user requirement: _api.py must not be edited by this feature."""
    api_path = Path(decrypt_pkg._api.__file__)
    assert hashlib.sha256(api_path.read_bytes()).hexdigest() == (
        "7b7561fd4cd6395aab9e2c64c45969b9995712fa93164d7a7e03778c11b58d8d"
    )
