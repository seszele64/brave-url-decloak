"""Process-wide, fork-safe persistent Node bridge for the default decrypt API.

The wire protocol lives in ``_cli_runtime.PipeProcess``; this module only owns
the lifecycle of one worker shared by all default-path API calls in a process.
"""

from __future__ import annotations

import atexit
import json
import os
import select
import subprocess
import threading
import time
from pathlib import Path

from . import _api
from ._api import NodeBridgeError


def _new_process(bridge_path: Path):
    # Lazy import: _cli_runtime imports _api, so keep this out of module scope.
    from ._cli_runtime import PipeProcess

    return PipeProcess(bridge_path)


getpid = os.getpid
clock = time.monotonic
# The persistent path's read loop relies on select over a pipe; consult its
# availability alongside the fork-hook seam when choosing the fallback.
_pipe_select_available = hasattr(select, "select")

if hasattr(os, "register_at_fork"):
    def _register_at_fork(*, after_in_child=None):
        os.register_at_fork(after_in_child=after_in_child)
else:
    _register_at_fork = None


_singleton_lock = threading.Lock()
_default_bridge = None


def _bounded(message: object) -> NodeBridgeError:
    return NodeBridgeError(str(message)[:300])


class _DefaultBridge:
    def __init__(self) -> None:
        self._bridge_path = _api._BRIDGE
        self._lock = threading.Lock()
        self._owner_pid = getpid()
        self._proc = None
        self._closed = False

    def reset_after_fork(self) -> None:
        """Drop inherited state without ever touching the inherited lock/pipe."""
        self._lock = threading.Lock()
        self._owner_pid = getpid()
        self._proc = None
        # A worker closed in the parent must not stay closed in the child.
        self._closed = False

    def _start_locked(self) -> None:
        try:
            self._proc = _new_process(self._bridge_path)
        except (OSError, subprocess.SubprocessError) as exc:
            raise _bounded(f"could not run Node POPRF bridge: {exc}") from exc

    def _kill_locked(self) -> None:
        proc, self._proc = self._proc, None
        if proc is not None:
            try:
                proc.close()
            except Exception:
                pass

    def __call__(self, payload: dict, *, timeout: float) -> dict:
        deadline = clock() + timeout
        if getpid() != self._owner_pid:
            self.reset_after_fork()

        lock = self._lock
        remaining = max(0.0, deadline - clock())
        if not lock.acquire(timeout=remaining):
            # The worker was never contacted: do not close or reset it.
            raise NodeBridgeError("POPRF bridge lock wait timed out")
        try:
            if self._closed:
                raise NodeBridgeError("POPRF bridge is closed")
            remaining = max(0.0, deadline - clock())
            if remaining <= 0:
                raise NodeBridgeError("POPRF bridge request timed out")
            if self._proc is None:
                self._start_locked()
            remaining = max(0.0, deadline - clock())
            if remaining <= 0:
                raise NodeBridgeError("POPRF bridge request timed out")
            proc = self._proc
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
            proc.write_line(data)
            remaining = max(0.0, deadline - clock())
            if remaining <= 0:
                raise NodeBridgeError("POPRF bridge request timed out")
            raw = proc.read_line(remaining)
            if not raw.endswith(b"\n"):
                raise EOFError("stdout closed before a full reply line")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise NodeBridgeError("POPRF bridge returned a non-object response")
            if not result.get("ok"):
                raise _bounded(
                    "POPRF bridge reported failure: "
                    f"{result.get('error') or 'bridge signalled failure'}"
                )
            return result
        except NodeBridgeError:
            self._kill_locked()
            raise
        except Exception as exc:
            self._kill_locked()
            raise _bounded(f"POPRF bridge request failed: {exc}") from exc
        finally:
            lock.release()

    def close(self) -> None:
        if getpid() != self._owner_pid:
            self.reset_after_fork()
            return
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._kill_locked()


def get_default_bridge():
    global _default_bridge
    with _singleton_lock:
        if _default_bridge is None:
            _default_bridge = _DefaultBridge()
        return _default_bridge


def _after_in_child() -> None:
    global _singleton_lock
    bridge = _default_bridge
    if bridge is not None:
        bridge.reset_after_fork()
    _singleton_lock = threading.Lock()


def shutdown() -> None:
    global _default_bridge
    bridge = _default_bridge
    if bridge is None:
        return
    if getpid() != bridge._owner_pid:
        bridge.reset_after_fork()
        return
    bridge.close()
    _default_bridge = None


if _register_at_fork is not None:
    _register_at_fork(after_in_child=_after_in_child)

atexit.register(shutdown)
