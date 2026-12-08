"""Private, CLI-only runtime: one persistent Node worker plus a small thread pool."""

from __future__ import annotations

import atexit
import json
import os
import select
import subprocess
import tempfile
import threading
import time
from concurrent.futures import Executor, ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Sequence

from . import _api
from ._api import DecryptError, NodeBridgeError

_MAX_WORKERS = 8


class PipeProcess:
    """One `node poprf_bridge.mjs` with newline-framed stdin/stdout pipes."""

    def __init__(self, bridge_path: Path) -> None:
        self._stderr = tempfile.TemporaryFile()
        self._proc = subprocess.Popen(
            ["node", str(bridge_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
        )
        self._pending = b""
        self._closed = False

    def write_line(self, data: bytes) -> None:
        self._proc.stdin.write(data)
        self._proc.stdin.flush()

    def read_line(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while b"\n" not in self._pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("select timed out waiting for POPRF bridge reply")
            ready, _, _ = select.select([self._proc.stdout], [], [], remaining)
            if not ready:
                raise TimeoutError("select timed out waiting for POPRF bridge reply")
            chunk = os.read(self._proc.stdout.fileno(), 65536)
            if not chunk:
                raise EOFError("stdout closed before a full reply line")
            self._pending += chunk
        line, self._pending = self._pending.split(b"\n", 1)
        return line + b"\n"

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        try:
            self._proc.stdout.close()
        except OSError:
            pass
        self._stderr.close()


def _new_process(bridge_path: Path) -> PipeProcess:
    return PipeProcess(bridge_path)


def _make_pool(max_workers: int) -> Executor:
    return ThreadPoolExecutor(max_workers=max_workers)


def _bounded(message: object) -> NodeBridgeError:
    return NodeBridgeError(str(message)[:300])


class PersistentBridge:
    """Bridge-shaped callable backed by one lazily started Node process."""

    def __init__(
        self,
        bridge_path: Path = _api._BRIDGE,
        *,
        timeout: float = _api.DEFAULT_TIMEOUT,
        process_factory: Callable[[Path], PipeProcess] | None = None,
    ) -> None:
        self._bridge_path = bridge_path
        self._timeout = timeout
        self._process_factory = process_factory
        self._lock = threading.Lock()
        self._proc: PipeProcess | None = None
        self._closed = False
        atexit.register(self.close)

    def _ensure_started_locked(self) -> None:
        factory = self._process_factory if self._process_factory is not None else _new_process
        try:
            self._proc = factory(self._bridge_path)
        except (OSError, subprocess.SubprocessError) as exc:
            raise NodeBridgeError(f"could not run Node POPRF bridge: {exc}") from exc

    def _kill_locked(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.close()
            except Exception:
                pass

    def __call__(self, payload: dict) -> dict:
        with self._lock:
            if self._closed:
                raise NodeBridgeError("POPRF bridge is closed")
            if self._proc is None:
                self._ensure_started_locked()
            proc = self._proc
            try:
                data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
                proc.write_line(data)
                result = json.loads(proc.read_line(self._timeout))
            except NodeBridgeError:
                self._kill_locked()
                raise
            except Exception as exc:
                self._kill_locked()
                raise _bounded(f"POPRF bridge request failed: {exc}") from exc
            if not isinstance(result, dict):
                self._kill_locked()
                raise NodeBridgeError("POPRF bridge returned a non-object response")
            if not result.get("ok"):
                self._kill_locked()
                raise _bounded(
                    f"POPRF bridge reported failure: {result.get('error') or 'bridge signalled failure'}"
                )
            return result

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._kill_locked()


class CliRuntime:
    """Own the CLI's bridge and thread pool for one ``main()`` call."""

    def __init__(
        self,
        *,
        timeout: float = _api.DEFAULT_TIMEOUT,
        bridge: PersistentBridge | None = None,
    ) -> None:
        self.bridge = bridge if bridge is not None else PersistentBridge(timeout=timeout)

    def __enter__(self) -> CliRuntime:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def map_items(
        self,
        work: Callable[[str], tuple[bool, object]],
        items: Sequence[str],
    ) -> list[tuple[bool, object]]:
        def guarded(item: str) -> tuple[bool, object]:
            try:
                return work(item)
            except DecryptError as exc:
                return False, exc
            except Exception as exc:
                return False, DecryptError(f"unexpected CLI failure: {exc}")

        with _make_pool(min(len(items), _MAX_WORKERS)) as executor:
            return list(executor.map(guarded, items))

    def close(self) -> None:
        self.bridge.close()
