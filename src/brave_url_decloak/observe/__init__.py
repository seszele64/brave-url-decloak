"""Observe-only Brave cloak CLI surface.

Importable stubs for the contract in ``CONTRACT.observe-cli.md``.  The offline
decoder API in :mod:`brave_url_decloak` is deliberately untouched.
"""

from ._api import (
    BrowserAdapter,
    BrowserUnavailableError,
    CliArgs,
    CliInputError,
    NavEvent,
    NavigationBlockedError,
    ObserveResult,
    create_browser_adapter,
    main,
    normalize_cloak_url,
    observe_urls,
    parse_cli_args,
    select_external_url,
)

__all__ = [
    "CliInputError",
    "BrowserUnavailableError",
    "NavigationBlockedError",
    "CliArgs",
    "NavEvent",
    "ObserveResult",
    "BrowserAdapter",
    "normalize_cloak_url",
    "parse_cli_args",
    "select_external_url",
    "observe_urls",
    "create_browser_adapter",
    "main",
]
