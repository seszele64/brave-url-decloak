"""Bounded keep-alive HTTPS connection pool for the default POST path.

The module is imported lazily from ``_api._default_http_post``; importing it
creates only bookkeeping state, never a socket, connection or thread.
"""

from __future__ import annotations

import atexit
import http.client
import json
import os
import threading
import time
import urllib.parse

from ._api import DerivationServiceError

_MAX_CONNECTIONS: int = 8
_IDLE_TTL: float = 30.0

getpid = os.getpid
clock = time.monotonic

_TIMEOUT_MESSAGE = "network failure calling /api/urlkey: request timed out"
_NETWORK_PREFIX = "network failure calling /api/urlkey: "
_CREATOR_PID_ATTR = "_decloak_creator_pid"

_pool_lock = threading.Lock()
_pool: dict[tuple[str, str, int], list[_Entry]] = {}
_owner_pid: int = getpid()


class _Entry:
    def __init__(self, conn: object, last_used: float) -> None:
        self.conn = conn
        self.last_used = last_used


class _Timeout(Exception):
    pass


if hasattr(os, "register_at_fork"):
    def _register_at_fork(*, after_in_child=None) -> None:
        os.register_at_fork(after_in_child=after_in_child)
else:
    _register_at_fork = None


def _new_connection(host: str, port: int, timeout: float) -> http.client.HTTPSConnection:
    return http.client.HTTPSConnection(host, port, timeout=timeout)


def _endpoint(url: str) -> tuple[str, str, int, str]:
    parts = urllib.parse.urlparse(url)
    scheme = parts.scheme
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, parts.hostname, port, parts.path or "/"


def _ensure_owner_pid() -> None:
    global _pool_lock, _pool, _owner_pid
    pid = getpid()
    if pid == _owner_pid:
        return
    _pool = {}
    _pool_lock = threading.Lock()
    _owner_pid = pid


def _after_in_child() -> None:
    global _pool_lock, _pool, _owner_pid
    _pool = {}
    _pool_lock = threading.Lock()
    _owner_pid = getpid()


def shutdown() -> None:
    global _pool
    if getpid() != _owner_pid:
        _after_in_child()
        return
    with _pool_lock:
        entries = [entry for values in _pool.values() for entry in values]
        _pool = {}
    for entry in entries:
        _discard(entry.conn)


def _stamp_creator(conn: object) -> None:
    setattr(conn, _CREATOR_PID_ATTR, getpid())


def _checkout(key: tuple[str, str, int], deadline: float) -> tuple[object | None, bool]:
    _ensure_owner_pid()
    remaining = _remaining(deadline)
    if remaining <= 0 or not _pool_lock.acquire(timeout=remaining):
        raise _Timeout()
    expired = []
    conn = None
    reused = False
    try:
        entries = _pool.get(key)
        if entries:
            now = clock()
            while entries:
                entry = entries.pop()
                if now - entry.last_used > _IDLE_TTL:
                    expired.append(entry.conn)
                    continue
                conn = entry.conn
                reused = True
                break
    finally:
        _pool_lock.release()
    for stale in expired:
        _discard(stale)
    return conn, reused


def _checkin(key: tuple[str, str, int], conn: object, now: float) -> None:
    pid = getpid()
    if pid != _owner_pid or getattr(conn, _CREATOR_PID_ATTR, None) != pid:
        return
    surplus = None
    with _pool_lock:
        entries = _pool.setdefault(key, [])
        if len(entries) < _MAX_CONNECTIONS:
            entries.append(_Entry(conn, now))
        else:
            surplus = conn
    if surplus is not None:
        _discard(surplus)


def _discard(conn: object) -> None:
    if getattr(conn, _CREATOR_PID_ATTR, None) != getpid():
        return
    try:
        conn.close()
    except Exception:
        pass


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - clock())


def _apply_timeout(conn: object, deadline: float) -> float:
    remaining = _remaining(deadline)
    conn.timeout = remaining
    sock = getattr(conn, "sock", None)
    if sock is not None:
        sock.settimeout(remaining)
    return remaining


def _has_close_header(response: object) -> bool:
    getheader = getattr(response, "getheader", None)
    if getheader is None:
        return False
    value = getheader("Connection")
    if value is None:
        return False
    return any(token.strip().lower() == "close" for token in str(value).split(","))


def post(url: str, payload: dict, timeout: float) -> dict:
    _ensure_owner_pid()
    deadline = clock() + timeout
    scheme, host, port, path = _endpoint(url)
    key = (scheme, host, port)
    body = json.dumps(payload).encode("utf-8")

    for attempt in range(2):
        conn = None
        reused = False
        bytes_seen = False
        retained = False
        try:
            remaining = _remaining(deadline)
            if remaining <= 0:
                raise _Timeout()
            if attempt == 0:
                conn, reused = _checkout(key, deadline)
                if conn is None:
                    remaining = _remaining(deadline)
                    if remaining <= 0:
                        raise _Timeout()
                    conn = _new_connection(host, port, remaining)
                    _stamp_creator(conn)
            else:
                remaining = _remaining(deadline)
                if remaining <= 0:
                    raise _Timeout()
                conn = _new_connection(host, port, remaining)
                _stamp_creator(conn)

            remaining = _remaining(deadline)
            if remaining <= 0:
                raise _Timeout()
            _apply_timeout(conn, deadline)
            conn.request(
                "POST", path, body=body, headers={"Content-Type": "application/json"}
            )

            remaining = _remaining(deadline)
            if remaining <= 0:
                raise _Timeout()
            _apply_timeout(conn, deadline)
            response = conn.getresponse()
            bytes_seen = True

            remaining = _remaining(deadline)
            if remaining <= 0:
                raise _Timeout()
            _apply_timeout(conn, deadline)
            raw = response.read()

            if (
                getattr(response, "will_close", True) is False
                and not _has_close_header(response)
            ):
                _checkin(key, conn, clock())
                retained = True
            else:
                _discard(conn)

            if not 200 <= response.status <= 299:
                raise DerivationServiceError(f"HTTP {response.status} from /api/urlkey")
            try:
                result = json.loads(raw)
            except (ValueError, TypeError):
                raise DerivationServiceError("/api/urlkey returned invalid JSON") from None
            if not isinstance(result, dict):
                raise DerivationServiceError("/api/urlkey returned a non-object response")
            return result
        except _Timeout:
            if conn is not None and not retained:
                _discard(conn)
            raise DerivationServiceError(_TIMEOUT_MESSAGE) from None
        except DerivationServiceError:
            raise
        except Exception as exc:
            if conn is not None and not retained:
                _discard(conn)
            if attempt == 0 and reused and not bytes_seen:
                if _remaining(deadline) <= 0:
                    raise DerivationServiceError(_TIMEOUT_MESSAGE) from None
                continue
            raise DerivationServiceError((_NETWORK_PREFIX + str(exc))[:300]) from exc
    raise DerivationServiceError(_TIMEOUT_MESSAGE)


if _register_at_fork is not None:
    _register_at_fork(after_in_child=_after_in_child)

atexit.register(shutdown)
