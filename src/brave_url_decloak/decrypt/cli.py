"""CLI for decrypting Brave cloak URLs or bare tokens."""

from __future__ import annotations

import sys

from ._api import DecryptError, decrypt_token, decrypt_url


def _is_bare_token(value: str) -> bool:
    return "/" not in value and "#" not in value


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    usage = "usage: brave-decrypt <cloak-url-or-token> [<cloak-url-or-token> ...]"
    if not args:
        print(usage, file=sys.stderr)
        return 2
    if args[0] in ("-h", "--help"):
        print(usage)
        return 0

    failures = 0
    for index, item in enumerate(args, 1):
        try:
            result = decrypt_token(item) if _is_bare_token(item) else decrypt_url(item)
        except DecryptError as exc:
            failures += 1
            print(f"{index}. error: {exc}", file=sys.stderr)
            continue
        print(f"{index}. {result}")
    return 1 if failures else 0
