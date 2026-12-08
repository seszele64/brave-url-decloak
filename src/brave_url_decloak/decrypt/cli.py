"""CLI for decrypting Brave cloak URLs or bare tokens."""

from __future__ import annotations

import inspect
import sys
from typing import Callable

from . import _api
from ._api import Bridge, DecryptError, decrypt_token, decrypt_url
from ._cli_runtime import CliRuntime


def _is_bare_token(value: str) -> bool:
    return "/" not in value and "#" not in value


def _invoke_decrypt(fn: Callable, item: str, bridge: Bridge) -> str:
    if fn is _api.decrypt_token or fn is _api.decrypt_url:
        try:
            accepts_timeout = "timeout" in inspect.signature(bridge).parameters
        except (TypeError, ValueError):
            accepts_timeout = False

        def call(payload):
            if accepts_timeout:
                return bridge(payload, timeout=_api.DEFAULT_TIMEOUT)
            return bridge(payload)

        return fn(item, bridge=call)
    return fn(item)


def _work_item(item: str, bridge: Bridge) -> tuple[bool, str | BaseException]:
    names = globals()
    try:
        fn = names["decrypt_token"] if names["_is_bare_token"](item) else names["decrypt_url"]
        return True, _invoke_decrypt(fn, item, bridge)
    except DecryptError as exc:
        return False, exc
    except Exception as exc:
        return False, DecryptError(f"unexpected CLI failure: {exc}")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    usage = "usage: brave-decrypt <cloak-url-or-token> [<cloak-url-or-token> ...]"
    if not args:
        print(usage, file=sys.stderr)
        return 2
    if args[0] in ("-h", "--help"):
        print(usage)
        return 0

    with CliRuntime() as runtime:
        outcomes = runtime.map_items(lambda item: _work_item(item, runtime.bridge), args)

    failures = 0
    for index, (ok, value) in enumerate(outcomes, 1):
        if ok:
            print(f"{index}. {value}")
        else:
            failures += 1
            print(f"{index}. error: {value}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
