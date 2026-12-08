"""Bounded parallel batch API over the existing single-call decrypt functions."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import _api
from ._api import DEFAULT_TIMEOUT, Bridge, DecryptError, HttpPost

_DEFAULT_MAX_WORKERS = 8


@dataclass(frozen=True)
class DecryptOutcome:
    ok: bool
    value: str | None = None
    error: DecryptError | None = None


def _make_pool(max_workers: int) -> ThreadPoolExecutor:
    return ThreadPoolExecutor(max_workers=max_workers)


def _resolve_workers(max_workers: int | None) -> int:
    if max_workers is None:
        limit = _DEFAULT_MAX_WORKERS
    elif isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError("max_workers must be None or an integer >= 1")
    else:
        limit = max_workers
    return limit


def _run_one(name: str, item: str, kwargs: dict) -> DecryptOutcome:
    try:
        value = getattr(_api, name)(item, **kwargs)
    except DecryptError as exc:
        return DecryptOutcome(False, None, exc)
    except Exception as exc:
        message = f"unexpected batch failure: {exc}"
        return DecryptOutcome(False, None, DecryptError(message[:300]))
    return DecryptOutcome(True, value, None)


def _batch(
    items: Sequence[str],
    name: str,
    *,
    http_post: HttpPost | None,
    bridge: Bridge | None,
    timeout: float,
    max_workers: int | None,
) -> list[DecryptOutcome]:
    limit = _resolve_workers(max_workers)
    workers = min(len(items), limit)
    if not items:
        return []

    kwargs = {"http_post": http_post, "bridge": bridge, "timeout": timeout}

    def work(item: str) -> DecryptOutcome:
        return _run_one(name, item, kwargs)

    with _make_pool(workers) as pool:
        return list(pool.map(work, items))


def decrypt_tokens(
    tokens: Sequence[str],
    *,
    http_post: HttpPost | None = None,
    bridge: Bridge | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int | None = None,
) -> list[DecryptOutcome]:
    """Decrypt each token independently, returning outcomes in input order."""
    return _batch(
        tokens,
        "decrypt_token",
        http_post=http_post,
        bridge=bridge,
        timeout=timeout,
        max_workers=max_workers,
    )


def decrypt_urls(
    urls: Sequence[str],
    *,
    http_post: HttpPost | None = None,
    bridge: Bridge | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int | None = None,
) -> list[DecryptOutcome]:
    """Decrypt each cloak URL independently, returning outcomes in input order."""
    return _batch(
        urls,
        "decrypt_url",
        http_post=http_post,
        bridge=bridge,
        timeout=timeout,
        max_workers=max_workers,
    )
