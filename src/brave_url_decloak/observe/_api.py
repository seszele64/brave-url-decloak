"""Observe-only Brave cloak CLI.

This module never decodes a token and never drives a page beyond navigating to
the cloak URL the caller supplied.  The real browser seam is created lazily in
:func:`create_browser_adapter`; importing this module does not import Playwright.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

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

_ORIGIN = "https://search.brave.com"
_HOST = "search.brave.com"
_CLOAK_PATH = "/go/v1"
_OBSERVED_LABEL = "observed after your confirmation; not canonical, decoded, or verified"
_SETTLE_WINDOW_S = 1.5


class CliInputError(Exception):
    """Bad CLI arguments; mapped to exit code 2."""


class BrowserUnavailableError(Exception):
    """Playwright import/launch or environment failure; mapped to exit code 3."""


class NavigationBlockedError(Exception):
    """Page close/crash, navigation failure, or download during the wait."""


@dataclass(frozen=True)
class CliArgs:
    urls: tuple[str, ...]
    timeout_s: int


@dataclass(frozen=True)
class NavEvent:
    page_id: str
    frame_is_main: bool
    url: str


@dataclass(frozen=True)
class ObserveResult:
    input_url: str
    status: str
    observed_url: str | None
    detail: str | None


class BrowserAdapter:
    """Fake seam. Tests subclass or duck-type this; no real browser here."""

    def open(self, url: str) -> str:
        raise NotImplementedError("BrowserAdapter.open is not implemented")

    def wait_for_external_url(self, timeout_s: int) -> NavEvent | None:
        raise NotImplementedError(
            "BrowserAdapter.wait_for_external_url is not implemented"
        )

    def close_page(self, page_id: str) -> None:
        raise NotImplementedError("BrowserAdapter.close_page is not implemented")

    def close(self) -> None:
        raise NotImplementedError("BrowserAdapter.close is not implemented")


def normalize_cloak_url(raw: str) -> str:
    """Return the fixed-origin cloak URL for a raw or hash input form."""
    if not isinstance(raw, str) or not raw:
        raise CliInputError("a cloak URL is required")

    parts = urlsplit(raw)
    absolute = bool(parts.scheme or parts.netloc)
    if absolute:
        if parts.scheme != "https" or parts.netloc != _HOST:
            raise CliInputError("cloak URL must be on https://search.brave.com")
    elif not raw.startswith("/"):
        raise CliInputError("relative cloak URL must start with '/'")

    if parts.query:
        raise CliInputError("cloak URL must not contain a query string")

    path, fragment = parts.path, parts.fragment
    if path.startswith(_CLOAK_PATH + "/"):
        token = path[len(_CLOAK_PATH) + 1 :]
        if not token or "/" in token or fragment:
            raise CliInputError("invalid cloak token")
        suffix = _CLOAK_PATH + "/" + token
    elif path == _CLOAK_PATH and fragment:
        token = fragment
        if "/" in token:
            raise CliInputError("invalid cloak token")
        suffix = _CLOAK_PATH + "#" + fragment
    else:
        raise CliInputError("cloak URL must use /go/v1/<token> or /go/v1#<token>")

    return _ORIGIN + suffix


def parse_cli_args(argv: Sequence[str]) -> CliArgs:
    """Validate one to three cloak URLs and an optional 1..600 second timeout."""
    items = list(argv)
    timeout_s = 120
    raw_urls: list[str] = []
    index = 0
    while index < len(items):
        item = items[index]
        if item == "--timeout":
            if index + 1 >= len(items):
                raise CliInputError("--timeout requires a value")
            try:
                timeout_s = int(items[index + 1])
            except (TypeError, ValueError) as exc:
                raise CliInputError("--timeout must be an integer") from exc
            index += 2
            continue
        raw_urls.append(item)
        index += 1

    if not 1 <= len(raw_urls) <= 3:
        raise CliInputError("provide between one and three cloak URLs")
    if not 1 <= timeout_s <= 600:
        raise CliInputError("timeout must be between 1 and 600 seconds")

    return CliArgs(tuple(normalize_cloak_url(url) for url in raw_urls), timeout_s)


def select_external_url(events: list[NavEvent]) -> str | None:
    """Return the last qualifying main-frame external HTTP(S) URL, if any."""
    selected: str | None = None
    for event in events:
        if not event.frame_is_main:
            continue
        parts = urlsplit(event.url)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        if not parts.hostname:
            continue
        if parts.hostname == _HOST:
            continue
        selected = event.url
    return selected


def observe_urls(args: CliArgs, browser: BrowserAdapter) -> list[ObserveResult]:
    """Open, observe once, and close each link in input order.

    Each link's wait happens exactly once.  A timeout or block becomes a status;
    KeyboardInterrupt re-raises with the already-completed results attached so
    ``main`` can print them without inventing a line for the interrupted link.
    """
    results: list[ObserveResult] = []
    try:
        for url in args.urls:
            page_id: str | None = None
            try:
                page_id = browser.open(url)
                event = browser.wait_for_external_url(args.timeout_s)
                if isinstance(event, NavigationBlockedError):
                    # A browser seam may deliver the typed signal as a value
                    # instead of raising it; both mean the same blocked status.
                    results.append(
                        ObserveResult(
                            url, "blocked", None, str(event) or "navigation blocked"
                        )
                    )
                    continue
                if event is None:
                    results.append(
                        ObserveResult(
                            url,
                            "timeout",
                            None,
                            f"wait expired after {args.timeout_s}s with no external navigation",
                        )
                    )
                    continue

                selected = select_external_url([event])
                if selected is None:
                    if not event.frame_is_main:
                        detail = (
                            "only subframe navigation was observed; "
                            "no external main-frame navigation"
                        )
                    else:
                        detail = "post-open navigation was not an external HTTP(S) navigation"
                    results.append(ObserveResult(url, "blocked", None, detail))
                else:
                    results.append(ObserveResult(url, "observed", selected, None))
            except NavigationBlockedError as exc:
                results.append(
                    ObserveResult(url, "blocked", None, str(exc) or "navigation blocked")
                )
            except KeyboardInterrupt as exc:
                setattr(exc, "observed_results", tuple(results))
                raise
            finally:
                if page_id is not None:
                    browser.close_page(page_id)
    finally:
        browser.close()
    return results


class _PlaywrightBrowserAdapter(BrowserAdapter):
    """Real browser seam: event-only observation, no injection or interception."""

    def __init__(self, driver: object, browser: object, context: object) -> None:
        self._driver = driver
        self._browser = browser
        self._context = context
        self._pages: dict[str, object] = {}
        self._ids: dict[int, str] = {}
        self._children: dict[str, list[str]] = {}
        self._active_link: str | None = None
        self._next_id = 0
        self._blocked_reason: str | None = None
        self._nav_events: list[tuple[float, NavEvent]] = []
        context.on("page", self._track_popup)

    def _record_navigation(self, page: object, frame: object) -> None:
        # Callbacks are the authoritative arrival-order record: a wait slice
        # can span several navigations across several pages.
        page_id = self._ids.get(id(page))
        if page_id is None:
            return
        is_main = frame is page.main_frame or bool(
            getattr(frame, "is_main_frame", False)
        )
        self._nav_events.append(
            (time.monotonic(), NavEvent(page_id, is_main, frame.url))
        )

    def _mark_blocked(self, reason: str, page: object) -> None:
        # Ignore late events from a page whose link has already been closed.
        if id(page) not in self._ids:
            return
        if self._blocked_reason is None:
            self._blocked_reason = reason

    def _register(self, page: object) -> str:
        page_id = f"p{self._next_id}"
        self._next_id += 1
        self._ids[id(page)] = page_id
        self._pages[page_id] = page
        self._attach(page)
        return page_id

    def _track_popup(self, page: object) -> None:
        if id(page) in self._ids:
            return
        page_id = self._register(page)
        parent = self._active_link
        if parent is not None:
            self._children.setdefault(parent, []).append(page_id)
        else:
            self._children[page_id] = []

    def _attach(self, page: object) -> None:
        # Playwright calls close/crash handlers with the page and download
        # handlers with the Download object; zero-arg callbacks would raise.
        page.on("close", lambda *_: self._mark_blocked("page closed", page))
        page.on("crash", lambda *_: self._mark_blocked("page crashed", page))
        page.on("download", lambda *_: self._mark_blocked("download started", page))
        page.on("framenavigated", lambda frame, *_: self._record_navigation(page, frame))

    def _close_tree(self, page_id: str) -> None:
        for child in list(self._children.pop(page_id, [])):
            self._close_tree(child)
        page = self._pages.pop(page_id, None)
        if page is None:
            return
        self._ids.pop(id(page), None)
        try:
            page.close()
        except Exception:
            pass

    def open(self, url: str) -> str:
        # Blocked state belongs to one link only; a close/crash from the
        # previous link must not poison the next one.
        self._blocked_reason = None
        page = self._context.new_page()
        page_id = self._register(page)
        self._active_link = page_id
        self._children[page_id] = []
        try:
            page.goto(url)
        except Exception as exc:
            # The page was registered before goto: unregister and close it (and
            # any popup it spawned) so nothing leaks into the following link.
            self.close_page(page_id)
            raise NavigationBlockedError(f"navigation failed: {exc}") from exc
        return page_id

    def wait_for_external_url(self, timeout_s: int) -> NavEvent | None:
        try:
            from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        except Exception as exc:
            raise BrowserUnavailableError("Playwright is not available") from exc

        deadline = time.monotonic() + timeout_s
        settle_deadline: float | None = None
        candidate: NavEvent | None = None
        subframe_only: NavEvent | None = None
        cursor = 0
        # Anything recorded before this point is the initial cloak-page load.
        self._nav_events.clear()
        try:
            while True:
                if self._blocked_reason is not None:
                    raise NavigationBlockedError(self._blocked_reason)

                # Drain every event observed since the last pass, in order; a
                # single wait slice or several pages can deliver more than one.
                while cursor < len(self._nav_events):
                    observed_at, event = self._nav_events[cursor]
                    cursor += 1
                    if not event.frame_is_main:
                        # A subframe navigation is nonqualifying, but it is a
                        # post-open event: keep it as a fallback so a
                        # subframe-only flow becomes blocked instead of
                        # timeout. Keep watching in case a main-frame nav
                        # qualifies later (which supersedes this fallback).
                        if candidate is None and subframe_only is None:
                            subframe_only = event
                        continue
                    if select_external_url([event]) is None:
                        if candidate is None:
                            # First post-open main-frame nav was nonqualifying
                            # and no candidate exists: return it as-is so the
                            # orchestrator records blocked.
                            return event
                        continue
                    if candidate is None:
                        # Anchor once; later qualifying events replace the
                        # candidate but never restart the settle window.
                        settle_deadline = min(observed_at + _SETTLE_WINDOW_S, deadline)
                    candidate = event

                stop = deadline
                if settle_deadline is not None:
                    stop = min(stop, settle_deadline)
                remaining = stop - time.monotonic()
                if remaining <= 0:
                    return candidate if candidate is not None else subframe_only
                slice_ms = max(1, min(100, int(remaining * 1000)))
                for page in list(self._pages.values()):
                    if time.monotonic() >= stop:
                        break
                    try:
                        frame = page.wait_for_event("framenavigated", timeout=slice_ms)
                    except PlaywrightTimeoutError:
                        continue
                    self._record_navigation(page, frame)
        except (NavigationBlockedError, KeyboardInterrupt):
            raise
        except Exception as exc:
            raise NavigationBlockedError(f"navigation failed: {exc}") from exc

    def close_page(self, page_id: str) -> None:
        if page_id not in self._pages:
            return
        self._close_tree(page_id)
        if self._active_link == page_id:
            self._active_link = None

    def close(self) -> None:
        for resource in (self._context, self._browser):
            try:
                resource.close()
            except Exception:
                pass
        try:
            self._driver.__exit__(None, None, None)
        except Exception:
            pass


def create_browser_adapter() -> BrowserAdapter:
    """Launch a visible installed Chrome in a fresh context, lazily."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        raise BrowserUnavailableError("Playwright is not available") from exc

    driver = None
    try:
        driver = sync_playwright()
        playwright = driver.__enter__()
        browser = playwright.chromium.launch(headless=False, channel="chrome")
        context = browser.new_context()
    except Exception as exc:
        if driver is not None:
            try:
                driver.__exit__(None, None, None)
            except Exception:
                pass
        raise BrowserUnavailableError(f"Chrome could not be launched: {exc}") from exc
    return _PlaywrightBrowserAdapter(driver, browser, context)


def _format_result(index: int, result: ObserveResult) -> str:
    if result.status == "observed":
        return f"{index}. observed: {result.observed_url} ({_OBSERVED_LABEL})"
    if result.status == "timeout":
        return f"{index}. timeout: {result.detail}"
    return f"{index}. blocked: {result.detail}"


def main(argv: tuple[str, ...] | None = None) -> int:
    if argv is None:
        argv = tuple(sys.argv[1:])

    try:
        args = parse_cli_args(argv)
    except CliInputError:
        return 2

    # Resolve these at call time from the public package module so callers can
    # replace either seam before invoking main.
    package = sys.modules.get(__package__)
    factory = (
        getattr(package, "create_browser_adapter", create_browser_adapter)
        if package is not None
        else create_browser_adapter
    )
    observe = (
        getattr(package, "observe_urls", observe_urls)
        if package is not None
        else observe_urls
    )

    try:
        browser = factory()
    except BrowserUnavailableError:
        return 3
    # A replaceable factory may hand back an adapter type rather than an
    # already-built instance; obtain the usable adapter here.
    if isinstance(browser, type):
        browser = browser()

    try:
        results = observe(args, browser)
    except KeyboardInterrupt as exc:
        for index, result in enumerate(getattr(exc, "observed_results", ()), 1):
            print(_format_result(index, result))
        return 130

    for index, result in enumerate(results, 1):
        print(_format_result(index, result))
    return 0 if all(result.status == "observed" for result in results) else 1
