"""Executable specification for tasks/api-batch/CONTRACT.md -- Feature 1 only.

Authored from the contract alone; no file under ``src/`` was opened.  Behaviours
13-24 (pooled default HTTP POST) are deferred to a later authoring pass and are
not tested here.  Every observation goes through a contract-listed seam.  No
network calls and no real Node process occur: subprocess.Popen is fenced by an
autouse fixture and every POST is a fake.
"""

from __future__ import annotations

import base64
import importlib
import inspect
import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError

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

DOMAIN = b"urlcloak-ct-v1"
KEY = bytes(range(32))
DERIVATION_REPLY = {"evaluated_element": "ZXZhbHVhdGVk", "proof": "cHJvb2Y="}
DEFAULT_TIMEOUT = 30.0  # from the contract's unchanged-signature block
HTTP_POOL = "brave_url_decloak.decrypt._http_pool"

DECRYPT_TOKEN_SIGNATURE = (
    "(token: 'str', *, http_post: 'HttpPost | None' = None, "
    "bridge: 'Bridge | None' = None, timeout: 'float' = 30.0) -> 'str'"
)
DECRYPT_URL_SIGNATURE = "(url: 'str', **kwargs) -> 'str'"

_MISSING = object()


# ---------- contract-derived helpers (independent of the code under test) ----------


def _forbidden(*args, **kwargs):
    raise AssertionError("a forbidden path was taken: " + repr((args, kwargs)))


def _require_public(name):
    """Missing public names are reported as the missing contract surface."""
    value = getattr(decrypt_pkg, name, _MISSING)
    assert value is not _MISSING, f"missing public name brave_url_decloak.decrypt.{name}"
    return value


def _require_batch():
    """Import the private batch module lazily so absence is a red test, not a
    collection error that hides all other results."""
    try:
        return importlib.import_module("brave_url_decloak.decrypt._api_batch")
    except ModuleNotFoundError as exc:
        pytest.fail(f"missing module brave_url_decloak.decrypt._api_batch: {exc}")


def _make_signed_token(private=None, plaintext=b"example.com/path"):
    """Build a valid token locally, in the shape used by the existing fixtures."""
    private = private if private is not None else Ed25519PrivateKey.generate()
    public_b64 = base64.b64encode(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode()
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
    token = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return token, public_b64


def _public_key_b64(private):
    return base64.b64encode(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode()


def _state_for(payload):
    """Payload-derived state: a worker hardcoding one state cannot pass."""
    return base64.b64encode(("echo:" + payload["infoB64"]).encode()).decode()


def _bridge_reply(payload):
    if payload["op"] == "blind":
        return {
            "ok": True,
            "states": [_state_for(payload)],
            "blindedMessages": ["YmxpbmRlZA=="],
        }
    return {"ok": True, "outputs": [base64.b64encode(KEY + b"\xbb" * 32).decode()]}


def _strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings_in(item)


def _annotation_text(value):
    if value is inspect.Parameter.empty:
        return ""
    if isinstance(value, str):
        return value.strip("'\"")
    return str(value)


# ---------- doubles for contract boundaries ----------


class FakeProcess:
    """In-memory pipe worker; records writes, deadlines and teardown signals."""

    def __init__(self, *, overlap=None, on_write=None, on_read=None):
        self.written = []
        self.read_timeouts = []
        self.close_count = 0
        self.terminate_count = 0
        self.kill_count = 0
        self.wait_count = 0
        self.overlap = overlap
        self.on_write = on_write
        self.on_read = on_read
        self._busy = False

    def write_line(self, data):
        if self.overlap is not None:
            with self.overlap["lock"]:
                if self._busy:
                    self.overlap["seen"].append("second write while first read in flight")
                self._busy = True
        self.written.append(bytes(data))
        if self.on_write is not None:
            self.on_write(len(self.written))

    def read_line(self, timeout):
        self.read_timeouts.append(timeout)
        if self.on_read is not None:
            self.on_read(timeout)
        if self.overlap is not None:
            # Widen the in-flight window; not a wall-clock assertion.
            time.sleep(0.01)
            with self.overlap["lock"]:
                if not self._busy:
                    self.overlap["seen"].append("read without a matching write")
                self._busy = False
        return json.dumps(_bridge_reply(json.loads(self.written[-1]))).encode() + b"\n"

    def close(self):
        self.close_count += 1

    def terminate(self):
        self.terminate_count += 1

    def kill(self):
        self.kill_count += 1

    def wait(self, timeout=None):
        self.wait_count += 1


class Spawner:
    """The ``_api_runtime._new_process`` seam: records every worker created."""

    def __init__(self):
        self.created = []
        self.next_processes = []

    def __call__(self, bridge_path):
        proc = self.next_processes.pop(0) if self.next_processes else FakeProcess()
        self.created.append(proc)
        return proc


class PostRecorder(list):
    """Truthy list that is also callable as ``http_post`` (existing fixture shape)."""

    def __bool__(self):
        return True

    def __call__(self, url, payload, timeout):
        self.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)


class RecordingPool:
    """Wraps a real ThreadPoolExecutor through the ``_api_batch._make_pool`` seam."""

    def __init__(self, workers):
        self.workers = workers
        self.shutdown_calls = 0
        self._executor = ThreadPoolExecutor(max_workers=workers)

    def __enter__(self):
        self._executor.__enter__()
        return self

    def __exit__(self, *exc):
        result = self._executor.__exit__(*exc)
        self.shutdown_calls += 1
        return result

    def map(self, fn, items, *args, **kwargs):
        return self._executor.map(fn, items, *args, **kwargs)

    def submit(self, fn, *args, **kwargs):
        return self._executor.submit(fn, *args, **kwargs)

    def shutdown(self, wait=True, **kwargs):
        self.shutdown_calls += 1
        return self._executor.shutdown(wait=wait, **kwargs)


def _install_pool_recorder(monkeypatch):
    api_batch = _require_batch()
    seen = []

    def make_pool(workers):
        pool = RecordingPool(workers)
        seen.append(pool)
        return pool

    monkeypatch.setattr(api_batch, "_make_pool", make_pool)
    return seen


# ---------- fixtures ----------


@pytest.fixture(autouse=True)
def _no_real_node(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", _forbidden)


@pytest.fixture
def runtime():
    module = importlib.import_module("brave_url_decloak.decrypt._api_runtime")
    module.shutdown()
    yield module
    module.shutdown()


@pytest.fixture
def spawner(runtime, monkeypatch):
    instance = Spawner()
    monkeypatch.setattr(runtime, "_new_process", instance)
    return instance


@pytest.fixture
def post_spy(monkeypatch):
    calls = PostRecorder()
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", calls)
    return calls


@pytest.fixture
def tokens_for(monkeypatch):
    """Build n signed tokens sharing one key, each with its own distinct URL."""

    def build(n):
        signer = Ed25519PrivateKey.generate()
        public_b64 = _public_key_b64(signer)
        tokens, urls = [], []
        for index in range(n):
            plaintext = f"example.com/path-{index}".encode()
            token, _ = _make_signed_token(signer, plaintext)
            tokens.append(token)
            urls.append("https://" + plaintext.decode())
        monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", public_b64)
        return tokens, urls

    return build


# ---------- B1: one single-call delegation per item, verbatim kwargs ----------


def test_decrypt_tokens_calls_api_decrypt_token_once_per_item_with_verbatim_kwargs(
    monkeypatch, tokens_for,
):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, urls = tokens_for(4)
    by_token = dict(zip(tokens, urls))
    calls = []

    def spy(token, **kwargs):
        calls.append((token, kwargs))
        return by_token[token]

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", spy)
    post_marker, bridge_marker = object(), object()

    outcomes = tokens_fn(
        tokens, http_post=post_marker, bridge=bridge_marker, timeout=7,
    )

    assert [token for token, _ in calls] == tokens
    assert len(calls) == len(tokens)
    assert all(set(kwargs) == {"http_post", "bridge", "timeout"} for _, kwargs in calls)
    assert all(
        kwargs["http_post"] is post_marker
        and kwargs["bridge"] is bridge_marker
        and kwargs["timeout"] == 7
        for _, kwargs in calls
    )
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok and outcome.error is None for outcome in outcomes)


def test_decrypt_urls_calls_api_decrypt_url_once_per_item_with_verbatim_kwargs(
    monkeypatch, tokens_for,
):
    urls_fn = _require_public("decrypt_urls")
    tokens, urls = tokens_for(4)
    inputs = ["https://search.brave.com/go/v1#" + token for token in tokens]
    by_input = dict(zip(inputs, urls))
    calls = []

    def spy(url, **kwargs):
        calls.append((url, kwargs))
        return by_input[url]

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_url", spy)
    post_marker, bridge_marker = object(), object()

    outcomes = urls_fn(
        inputs, http_post=post_marker, bridge=bridge_marker, timeout=7,
    )

    assert [url for url, _ in calls] == inputs
    assert len(calls) == len(inputs)
    assert all(set(kwargs) == {"http_post", "bridge", "timeout"} for _, kwargs in calls)
    assert all(
        kwargs["http_post"] is post_marker
        and kwargs["bridge"] is bridge_marker
        and kwargs["timeout"] == 7
        for _, kwargs in calls
    )
    assert [outcome.value for outcome in outcomes] == urls


def test_decrypt_urls_batch_accepts_cloak_url_and_bare_token_forms(tokens_for, post_spy):
    urls_fn = _require_public("decrypt_urls")
    tokens, expected = tokens_for(2)
    inputs = ["https://search.brave.com/go/v1#" + tokens[0], tokens[1]]

    outcomes = urls_fn(inputs, bridge=_bridge_reply, http_post=post_spy)

    assert [outcome.value for outcome in outcomes] == expected
    assert all(outcome.ok for outcome in outcomes)


# ---------- B2: exactly n bridge op pairs and n POSTs, no batching/caching ----------


def test_each_item_sends_one_blind_one_finalize_and_one_post(tokens_for, post_spy):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, urls = tokens_for(4)
    seen = []

    def bridge(payload):
        seen.append(payload)
        return _bridge_reply(payload)

    outcomes = tokens_fn(tokens, bridge=bridge, http_post=post_spy)

    assert len(seen) == 2 * len(tokens)
    assert Counter(payload["op"] for payload in seen) == {
        "blind": len(tokens), "finalize": len(tokens),
    }
    assert set(payload["op"] for payload in seen) == {"blind", "finalize"}
    assert len(post_spy) == len(tokens)
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok for outcome in outcomes)


def test_duplicate_token_still_gets_its_own_blind_finalize_and_post(tokens_for, post_spy):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, urls = tokens_for(2)
    items = [tokens[0], tokens[0], tokens[1]]
    expected = [urls[0], urls[0], urls[1]]
    assert items[0] == items[1] and items[1] != items[2]
    seen = []

    def bridge(payload):
        seen.append(payload)
        return _bridge_reply(payload)

    outcomes = tokens_fn(items, bridge=bridge, http_post=post_spy)

    assert len(seen) == 2 * len(items), "a duplicate token was skipped"
    assert Counter(payload["op"] for payload in seen) == {
        "blind": len(items), "finalize": len(items),
    }
    assert set(payload["op"] for payload in seen) == {"blind", "finalize"}
    assert len(post_spy) == len(items), "a duplicate token's POST was memoized away"
    assert [outcome.value for outcome in outcomes] == expected
    assert all(outcome.ok and outcome.error is None for outcome in outcomes)
    assert outcomes[0] == outcomes[1], "the duplicate items did not get equal outcomes"


def test_blind_payloads_are_contract_exact_and_one_per_token(monkeypatch, post_spy):
    tokens_fn = _require_public("decrypt_tokens")
    # The 40-character sid comes from the token header, which is shared by one
    # search but differs across searches/moments. Vary iat independently of the
    # derivation index so a sid borrowed from a sibling token is detectable.
    # One signer keeps every token valid under the single public-key setting.
    signer = Ed25519PrivateKey.generate()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", _public_key_b64(signer))
    indices = [3, 4, 5]

    def indexed_token(index, iat):
        iv = bytes(range(12, 24))
        plaintext = f"example.com/path-{index}".encode()
        raw = (
            bytes([1]) + b"N" * 8 + iat.to_bytes(4, "little")
            + bytes([1]) + b"R" * 16 + bytes([0x80 | index])
            + iv + AESGCM(KEY).encrypt(iv, plaintext, None)
        )
        raw += signer.sign(DOMAIN + raw)
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    tokens = [
        indexed_token(index, 1700000000 + position)
        for position, index in enumerate(indices)
    ]
    seen = []

    def bridge(payload):
        seen.append(payload)
        return _bridge_reply(payload)

    tokens_fn(tokens, bridge=bridge, http_post=post_spy)

    blinds = [payload for payload in seen if payload["op"] == "blind"]
    assert len(blinds) == len(tokens)
    expected_sids = {token[:40] for token in tokens}
    assert len(expected_sids) > 1, "test tokens must have distinct session headers"
    expected_inputs = Counter(
        (base64.b64encode(str(index).encode()).decode(),) for index in indices
    )
    assert Counter(tuple(payload["inputsB64"]) for payload in blinds) == expected_inputs
    actual_sids = set()
    for payload in blinds:
        info = json.loads(base64.b64decode(payload["infoB64"]))
        assert info == {"d": "urlkey", "sid": info["sid"]}
        assert info["sid"] in expected_sids
        index = int(base64.b64decode(payload["inputsB64"][0]))
        assert index in indices
        assert info["sid"] == tokens[indices.index(index)][:40]
        assert payload["inputsB64"] == [base64.b64encode(str(index).encode()).decode()]
        actual_sids.add(info["sid"])
    assert actual_sids == expected_sids, "a token's blind op was skipped or duplicated"


def test_each_finalize_carries_only_its_own_blind_state(monkeypatch, post_spy):
    tokens_fn = _require_public("decrypt_tokens")
    # Distinct 40-character headers (vary iat under one signer) make the
    # sid == this token's header assertion able to catch a sibling's sid.
    signer = Ed25519PrivateKey.generate()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", _public_key_b64(signer))
    indices = [3, 4, 5]

    def indexed_token(index, iat):
        iv = bytes(range(12, 24))
        plaintext = f"example.com/path-{index}".encode()
        raw = (
            bytes([1]) + b"N" * 8 + iat.to_bytes(4, "little")
            + bytes([1]) + b"R" * 16 + bytes([0x80 | index])
            + iv + AESGCM(KEY).encrypt(iv, plaintext, None)
        )
        raw += signer.sign(DOMAIN + raw)
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    tokens = [
        indexed_token(index, 1700000000 + position)
        for position, index in enumerate(indices)
    ]
    assert len({token[:40] for token in tokens}) > 1, "tokens must have distinct session headers"
    exchange = []
    guard = threading.Lock()

    def bridge(payload):
        reply = _bridge_reply(payload)
        if payload["op"] == "blind":
            index = int(base64.b64decode(payload["inputsB64"][0]))
            reply["states"] = [base64.b64encode(f"echo:state-{index}".encode()).decode()]
        with guard:
            exchange.append((payload, reply))
        return reply

    tokens_fn(tokens, bridge=bridge, http_post=post_spy)

    blind_state = {}
    finalize_state = {}
    marker = base64.b64encode(b"echo:state-").decode().rstrip("=")
    for payload, reply in exchange:
        sid = json.loads(base64.b64decode(payload["infoB64"]))["sid"]
        # Each token has its own session header here, and the per-token POPRF
        # input identifies which blind/finalize pair this operation belongs to.
        key = tuple(payload["inputsB64"])
        index = int(base64.b64decode(key[0]))
        assert index in indices
        assert sid == tokens[indices.index(index)][:40]
        if payload["op"] == "blind":
            blind_state[key] = reply["states"][0]
        else:
            carried = [text for text in _strings_in(payload) if text.startswith(marker)]
            finalize_state[key] = carried
    expected_keys = {
        (base64.b64encode(str(index).encode()).decode(),) for index in indices
    }
    assert set(blind_state) == expected_keys
    assert set(finalize_state) == set(blind_state)
    for key, state in blind_state.items():
        assert finalize_state[key] == [state], "a token reused another token's blinded state"


def test_five_tokens_spawn_once_and_write_ten_framed_lines_with_five_posts(
    runtime, spawner, tokens_for, post_spy, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    _require_batch()
    tokens, urls = tokens_for(5)
    proc = FakeProcess()
    spawner.next_processes.append(proc)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)

    outcomes = tokens_fn(tokens, http_post=post_spy)

    assert len(spawner.created) == 1, "batch did not share one process-wide worker"
    assert len(proc.written) == 10, "wrong number of bridge requests"
    assert all(line.endswith(b"\n") for line in proc.written), "a request was not newline-framed"
    assert Counter(json.loads(line)["op"] for line in proc.written) == {
        "blind": 5, "finalize": 5,
    }
    assert len(post_spy) == 5
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok for outcome in outcomes)


# ---------- B3: one fresh executor per call, cap, independent concurrent calls ----------


def test_each_call_creates_its_own_executor_with_min_n_and_eight(monkeypatch, tokens_for):
    seen = _install_pool_recorder(monkeypatch)
    tokens_fn = _require_public("decrypt_tokens")
    first_tokens, first_urls = tokens_for(3)
    second_tokens, second_urls = tokens_for(10)
    by_token = dict(zip(first_tokens + second_tokens, first_urls + second_urls))
    monkeypatch.setattr(
        decrypt_pkg._api, "decrypt_token",
        lambda token, **kwargs: by_token[token],
    )

    tokens_fn(first_tokens)
    tokens_fn(second_tokens)

    assert [pool.workers for pool in seen] == [3, 8]
    assert seen[0] is not seen[1], "a module-scope executor was reused"
    assert seen[0].shutdown_calls >= 1 and seen[1].shutdown_calls >= 1


def test_two_concurrent_batch_calls_own_executors_and_share_one_bridge(
    runtime, spawner, tokens_for, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    api_batch = _require_batch()
    seen = []

    def make_pool(workers):
        pool = RecordingPool(workers)
        seen.append((threading.current_thread().name, pool))
        return pool

    monkeypatch.setattr(api_batch, "_make_pool", make_pool)
    tokens, urls = tokens_for(2)
    both_in_post = threading.Barrier(2, timeout=5)
    post_errors = []

    def post(url, payload, timeout):
        try:
            both_in_post.wait()  # only reachable if both calls are running
        except BaseException as exc:
            post_errors.append(exc)
            raise
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)
    box = {}

    def run(name, token):
        try:
            box[name] = tokens_fn([token])
        except BaseException as exc:
            box[name + "_error"] = exc

    threads = [
        threading.Thread(target=run, args=("left", tokens[0]), name="left"),
        threading.Thread(target=run, args=("right", tokens[1]), name="right"),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)

    assert not any(thread.is_alive() for thread in threads)
    assert "left_error" not in box and "right_error" not in box, box
    assert post_errors == []
    assert [outcome.value for outcome in box["left"]] == [urls[0]]
    assert [outcome.value for outcome in box["right"]] == [urls[1]]
    assert {name for name, _ in seen} == {"left", "right"}
    assert seen[0][1] is not seen[1][1]
    assert len(spawner.created) == 1, "batch calls did not share the bridge singleton"


# ---------- B4: input order and empty input ----------


def test_results_are_in_input_order_when_posts_finish_in_reverse(monkeypatch):
    tokens_fn = _require_public("decrypt_tokens")
    # The shared sid cannot identify a token in the POST body, so give each
    # item a distinct derivation index and relay it via the blinded element.
    signer = Ed25519PrivateKey.generate()
    monkeypatch.setattr(decrypt_pkg._api, "SIGNATURE_PUBLIC_KEY_B64", _public_key_b64(signer))
    # Non-monotonic on purpose: input order must not be derived from index order.
    indices = [5, 3, 4]

    def indexed_token(index):
        iv = bytes(range(12, 24))
        plaintext = f"example.com/path-{index}".encode()
        raw = (
            bytes([1]) + b"N" * 8 + (1700000000).to_bytes(4, "little")
            + bytes([1]) + b"R" * 16 + bytes([0x80 | index])
            + iv + AESGCM(KEY).encrypt(iv, plaintext, None)
        )
        raw += signer.sign(DOMAIN + raw)
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    tokens = [indexed_token(index) for index in indices]
    urls = ["https://example.com/path-" + str(index) for index in indices]
    released = {index: threading.Event() for index in indices}
    all_started = threading.Barrier(3, timeout=5)
    completion = []

    def bridge(payload):
        reply = _bridge_reply(payload)
        if payload["op"] == "blind":
            index = int(base64.b64decode(payload["inputsB64"][0]))
            reply["blindedMessages"] = [
                base64.b64encode(f"blind-{index}".encode()).decode()
            ]
            all_started.wait()
        return reply

    def post(url, payload, timeout):
        marker = base64.b64decode(payload["blinded_element"]).decode()
        assert marker.startswith("blind-")
        index = int(marker.split("-", 1)[1])
        assert index in indices
        if index == indices[0]:
            assert released[indices[1]].wait(5)
        elif index == indices[1]:
            assert released[indices[2]].wait(5)
        completion.append(index)
        released[index].set()
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)

    outcomes = tokens_fn(tokens, bridge=bridge, http_post=post, max_workers=3)

    assert completion == [indices[2], indices[1], indices[0]], "posts did not finish in reverse order"
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok for outcome in outcomes)


def test_empty_input_returns_empty_without_pool_spawn_or_post(monkeypatch, runtime, spawner):
    tokens_fn = _require_public("decrypt_tokens")
    urls_fn = _require_public("decrypt_urls")
    api_batch = _require_batch()
    pools = []

    def make_pool(workers):
        pools.append(workers)
        return _forbidden(workers)

    monkeypatch.setattr(api_batch, "_make_pool", make_pool)
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "decrypt_url", _forbidden)

    assert tokens_fn([]) == []
    assert urls_fn([]) == []
    assert pools == []
    assert spawner.created == []


# ---------- B5: per-item failures, outcome shape, no truncation ----------


def test_decrypt_outcome_is_a_frozen_two_shape_dataclass():
    outcome_cls = _require_public("DecryptOutcome")
    success = outcome_cls(ok=True, value="https://example.com/path", error=None)
    assert success == outcome_cls(True, "https://example.com/path", None)
    assert success.ok is True and success.value == "https://example.com/path"
    assert success.error is None
    error = InvalidCloakDataError("bad token")
    failure = outcome_cls(ok=False, value=None, error=error)
    assert failure == outcome_cls(False, None, error)
    assert failure.ok is False and failure.value is None and failure.error is error
    with pytest.raises(FrozenInstanceError):
        success.value = "https://other.example"


def test_one_failing_item_does_not_abort_and_keeps_its_typed_error(monkeypatch, tokens_for):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, urls = tokens_for(3)
    sentinel = InvalidCloakDataError("bad token")

    def spy(token, **kwargs):
        if token == tokens[1]:
            raise sentinel
        return urls[tokens.index(token)]

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", spy)

    outcomes = tokens_fn(tokens)

    assert len(outcomes) == 3
    assert all(outcome is not None for outcome in outcomes)
    assert outcomes[0].ok and outcomes[0].value == urls[0]
    assert outcomes[2].ok and outcomes[2].value == urls[2]
    assert outcomes[1].ok is False and outcomes[1].value is None
    assert outcomes[1].error is sentinel
    assert "Traceback" not in str(outcomes[1].error)


# ---------- B6: error identity, wrapping bound, BaseException propagation ----------


@pytest.mark.parametrize("error_cls", [
    DecryptError,
    InvalidCloakDataError,
    NodeBridgeError,
    PoprfRejectedError,
    DerivationServiceError,
])
def test_decrypt_error_subclass_is_captured_by_identity(error_cls, monkeypatch, tokens_for):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, _ = tokens_for(2)
    sentinel = error_cls("typed failure")

    def spy(token, **kwargs):
        if token == tokens[0]:
            raise sentinel
        return "https://ok.example"

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", spy)

    outcomes = tokens_fn(tokens)

    assert outcomes[0].error is sentinel
    assert outcomes[0].ok is False and outcomes[0].value is None
    assert outcomes[1].ok is True and outcomes[1].value == "https://ok.example"


@pytest.mark.parametrize("message", ["boom", "x" * 1000])
def test_unexpected_exception_is_wrapped_with_bounded_message(message, monkeypatch, tokens_for):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, _ = tokens_for(2)

    def spy(token, **kwargs):
        if token == tokens[0]:
            raise RuntimeError(message)
        return "https://ok.example"

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", spy)

    outcomes = tokens_fn(tokens)
    error = outcomes[0].error

    assert isinstance(error, DecryptError)
    assert str(error).startswith("unexpected batch failure:")
    assert len(str(error)) <= 300
    assert "Traceback" not in str(error)
    if message == "boom":
        assert "boom" in str(error)
    assert outcomes[1].ok is True and outcomes[1].value == "https://ok.example"


@pytest.mark.parametrize("exc_cls", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_base_exceptions_propagate_and_executor_is_shut_down(exc_cls, monkeypatch, tokens_for):
    tokens_fn = _require_public("decrypt_tokens")
    seen = _install_pool_recorder(monkeypatch)
    tokens, _ = tokens_for(2)

    def spy(token, **kwargs):
        if token == tokens[0]:
            raise exc_cls()
        return "https://ok.example"

    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", spy)

    result = None
    with pytest.raises(exc_cls):
        result = tokens_fn(tokens)

    assert result is None, "an outcome list was returned despite a propagating exception"
    assert len(seen) == 1
    assert seen[0].shutdown_calls >= 1, "the per-call executor was not shut down"


# ---------- B7: one bridge request in flight; POSTs overlap ----------


def test_pipe_serializes_bridge_io_and_posts_overlap(
    runtime, spawner, tokens_for, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    _require_batch()
    tokens, urls = tokens_for(2)
    overlap = {"lock": threading.Lock(), "seen": []}
    proc = FakeProcess(overlap=overlap)
    spawner.next_processes.append(proc)
    both_in_post = threading.Barrier(2, timeout=5)
    post_errors = []

    def post(url, payload, timeout):
        try:
            both_in_post.wait()  # only reached if no new lock wraps bridge I/O or POSTs
        except BaseException as exc:
            post_errors.append(exc)
            raise
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)

    outcomes = tokens_fn(tokens)

    assert post_errors == [], "POSTs did not overlap"
    assert overlap["seen"] == [], "two bridge requests were in flight on one pipe"
    assert all(outcome.ok for outcome in outcomes)
    assert [outcome.value for outcome in outcomes] == urls
    assert Counter(json.loads(line)["op"] for line in proc.written) == {
        "blind": 2, "finalize": 2,
    }


# ---------- B8: no import-time capture; PID change drops worker without signals ----------


def test_pid_change_drops_inherited_worker_without_teardown_and_starts_lazily(
    runtime, spawner, tokens_for, post_spy, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    _require_batch()
    tokens, urls = tokens_for(3)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)

    assert spawner.created == [], "a worker was captured/created at import time"

    first = tokens_fn(tokens)
    assert [outcome.value for outcome in first] == urls
    assert len(spawner.created) == 1
    inherited = spawner.created[0]

    monkeypatch.setattr(runtime, "getpid", lambda: os.getpid() + 1000)
    assert len(spawner.created) == 1, "child spawned eagerly after the PID change"

    second = tokens_fn(tokens)

    assert [outcome.value for outcome in second] == urls
    assert len(spawner.created) == 2, "child did not start its own worker"
    assert spawner.created[1] is not inherited
    assert inherited.close_count == 0, "child closed the inherited pipe"
    assert inherited.terminate_count == 0
    assert inherited.kill_count == 0
    assert inherited.wait_count == 0
    assert len(post_spy) == 2 * len(tokens), "a result was memoized across the two calls"


# ---------- B9: injection wins entirely ----------


def test_injected_bridge_creates_no_worker_and_is_used_twice_per_item(
    runtime, tokens_for, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    tokens, urls = tokens_for(3)
    monkeypatch.setattr(runtime, "_new_process", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "default_bridge", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", _forbidden)
    seen = []

    def bridge(payload):
        seen.append(payload["op"])
        return _bridge_reply(payload)

    calls = []

    def post(url, payload, timeout):
        calls.append((url, payload, timeout))
        return dict(DERIVATION_REPLY)

    outcomes = tokens_fn(tokens, bridge=bridge, http_post=post)

    assert Counter(seen) == {"blind": 3, "finalize": 3}
    assert len(calls) == 3
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok for outcome in outcomes)


def test_injected_post_never_imports_or_consults_the_http_pool(tokens_for, monkeypatch):
    monkeypatch.delitem(sys.modules, HTTP_POOL, raising=False)
    tokens_fn = _require_public("decrypt_tokens")
    _require_batch()
    tokens, urls = tokens_for(2)
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", _forbidden)
    calls = []

    def post(url, payload, timeout):
        calls.append(timeout)
        return dict(DERIVATION_REPLY)

    outcomes = tokens_fn(tokens, bridge=_bridge_reply, http_post=post)

    assert calls == [DEFAULT_TIMEOUT, DEFAULT_TIMEOUT]
    assert [outcome.value for outcome in outcomes] == urls
    assert HTTP_POOL not in sys.modules, "injected http_post imported the HTTP pool"


# ---------- B10: timeout keeps single-call meaning ----------


def test_each_bridge_op_gets_one_clock_plus_timeout_deadline(
    runtime, spawner, tokens_for, monkeypatch,
):
    tokens_fn = _require_public("decrypt_tokens")
    api_batch = _require_batch()
    seen = []

    def make_pool(workers):
        pool = RecordingPool(workers)
        seen.append(pool)
        return pool

    monkeypatch.setattr(api_batch, "_make_pool", make_pool)
    tokens, urls = tokens_for(2)
    now = [0.0]
    monkeypatch.setattr(runtime, "clock", lambda: now[0])
    write_now = [2.0, 6.0, 9.0, 13.0]
    reads = []

    proc = FakeProcess(
        on_write=lambda count: now.__setitem__(0, write_now[count - 1]),
        on_read=lambda timeout: reads.append((timeout, now[0])),
    )
    spawner.next_processes.append(proc)
    post_timeouts = []

    def post(url, payload, timeout):
        post_timeouts.append(timeout)
        return dict(DERIVATION_REPLY)

    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", post)

    outcomes = tokens_fn(tokens, timeout=7, max_workers=1)

    assert [outcome.value for outcome in outcomes] == urls
    assert seen and seen[0].workers == 1
    assert post_timeouts == [7, 7], "POST did not receive the original timeout"
    # Op starts 0, 2, 6, 9; writes at 2, 6, 9, 13 -> remaining budgets below.
    assert [timeout for timeout, _ in reads] == [5.0, 3.0, 4.0, 3.0]
    assert [at for _, at in reads] == write_now
    assert reads[0][0] > reads[1][0] and reads[2][0] > reads[3][0], (
        "deadline was not recomputed per bridge op (batch-wide deadline?)"
    )


# ---------- B11: validate max_workers first, then cap concurrency ----------


@pytest.mark.parametrize("bad", [0, -1, 1.5, 2.0, "2", object()])
def test_invalid_max_workers_raises_value_error_before_any_side_effect(
    bad, monkeypatch, runtime, tokens_for,
):
    tokens_fn = _require_public("decrypt_tokens")
    api_batch = _require_batch()
    pools = []

    def make_pool(workers):
        pools.append(workers)
        return _forbidden(workers)

    monkeypatch.setattr(api_batch, "_make_pool", make_pool)
    monkeypatch.setattr(runtime, "_new_process", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "default_http_post", _forbidden)
    monkeypatch.setattr(decrypt_pkg._api, "decrypt_token", _forbidden)
    tokens, _ = tokens_for(3)

    with pytest.raises(ValueError):
        tokens_fn(tokens, max_workers=bad)

    assert pools == []


@pytest.mark.parametrize("n,limit,expected", [
    (10, 3, 3),
    (2, 8, 2),
    (12, None, 8),
    (1, None, 1),
])
def test_effective_workers_are_min_n_and_limit(n, limit, expected, monkeypatch, tokens_for):
    tokens_fn = _require_public("decrypt_tokens")
    seen = _install_pool_recorder(monkeypatch)
    tokens, urls = tokens_for(n)
    monkeypatch.setattr(
        decrypt_pkg._api, "decrypt_token",
        lambda token, **kwargs: urls[tokens.index(token)],
    )

    outcomes = tokens_fn(tokens, max_workers=limit)

    assert [pool.workers for pool in seen] == [expected]
    assert [outcome.value for outcome in outcomes] == urls
    assert all(outcome.ok for outcome in outcomes)


# ---------- B12: signatures ----------


def test_single_call_signatures_unchanged_and_batch_signatures_exact():
    tokens_fn = _require_public("decrypt_tokens")
    urls_fn = _require_public("decrypt_urls")
    _require_public("DecryptOutcome")

    assert str(inspect.signature(decrypt_token)) == DECRYPT_TOKEN_SIGNATURE
    assert str(inspect.signature(decrypt_url)) == DECRYPT_URL_SIGNATURE

    for fn, first_name, ann in (
        (tokens_fn, "tokens", "Sequence"),
        (urls_fn, "urls", "Sequence"),
    ):
        params = list(inspect.signature(fn).parameters.values())
        assert [param.name for param in params] == [
            first_name, "http_post", "bridge", "timeout", "max_workers",
        ]
        assert params[0].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
        assert params[0].default is inspect.Parameter.empty
        assert [param.kind for param in params[1:]] == [
            inspect.Parameter.KEYWORD_ONLY,
        ] * 4
        assert [param.default for param in params[1:]] == [None, None, 30.0, None]
        assert ann in _annotation_text(params[0].annotation)
        assert "HttpPost" in _annotation_text(params[1].annotation)
        assert "Bridge" in _annotation_text(params[2].annotation)
        assert "float" in _annotation_text(params[3].annotation)
        assert "int" in _annotation_text(params[4].annotation)
        assert "DecryptOutcome" in _annotation_text(inspect.signature(fn).return_annotation)
