"""Offline contract tests for the observe CLI: result flow, exit codes, cleanup.

Source of truth: CONTRACT.observe-cli.md. Every browser boundary is a fake;
Playwright is either blocked or replaced with an in-memory module. No Chrome,
no network.
"""

import os
import subprocess
import sys
import textwrap
import time
import types
from collections import deque
from pathlib import Path

import pytest

from brave_url_decloak import observe as observe_module
from brave_url_decloak.observe import (
    BrowserUnavailableError,
    CliArgs,
    NavEvent,
    ObserveResult,
    observe_urls,
)

SRC = Path(__file__).resolve().parents[1] / "src"
A = "https://search.brave.com/go/v1/A"
B = "https://search.brave.com/go/v1/B"
FINAL = "https://example.org/final"
SECOND = "https://example.org/second"

OBSERVED_LABEL = "observed after your confirmation; not canonical, decoded, or verified"
TIMEOUT_TOLERANCE = 0.3  # scheduling slack for wall-clock deadline assertions


def observed_line(index, url):
    return f"{index}. observed: {url} ({OBSERVED_LABEL})"


def timeout_line(index, detail):
    return f"{index}. timeout: {detail}"


def blocked_line(index, detail):
    return f"{index}. blocked: {detail}"


def _event(url, *, page_id="p", frame_is_main=True):
    return NavEvent(page_id=page_id, frame_is_main=frame_is_main, url=url)


def _blocked(reason):
    # Resolve the public typed signal through the module interface so a stub
    # that has not defined it yet fails on the missing behaviour, not on an
    # import error in the test module.
    return observe_module.NavigationBlockedError(reason)


class FakeAdapter:
    """In-memory BrowserAdapter double; records every call it receives."""

    def __init__(self, *, events=None, errors=None, log=None):
        self.events = list(events or [])
        self.errors = dict(errors or {})
        self.log = [] if log is None else log
        self.pages = []

    def open(self, url):
        self.log.append(("open", url))
        page_id = f"p{len(self.pages)}"
        self.pages.append(page_id)
        return page_id

    def wait_for_external_url(self, timeout_s):
        self.log.append(("wait", timeout_s))
        index = len(self.pages) - 1
        if index in self.errors:
            raise self.errors[index]
        if index < len(self.events):
            return self.events[index]
        return None

    def close_page(self, page_id):
        self.log.append(("close_page", page_id))

    def close(self):
        self.log.append(("close",))


def scripted_adapter_factory(events=None, errors=None):
    """Build a BrowserAdapter instance for patching into ``main``.

    The contract fixes ``create_browser_adapter() -> BrowserAdapter``: main
    uses the returned object directly, so the double must be an instance,
    not a class.
    """
    events = list(events or [])
    errors = dict(errors or {})
    made = []

    class ScriptedAdapter:
        def __init__(self):
            self.log = []
            made.append(self)

        def open(self, url):
            self.log.append(("open", url))
            return f"p{sum(1 for c in self.log if c[0] == 'open') - 1}"

        def wait_for_external_url(self, timeout_s):
            self.log.append(("wait", timeout_s))
            index = sum(1 for c in self.log if c[0] == "open") - 1
            if index in errors:
                raise errors[index]
            if index < len(events):
                return events[index]
            return None

        def close_page(self, page_id):
            self.log.append(("close_page", page_id))

        def close(self):
            self.log.append(("close",))

    return ScriptedAdapter(), made


class _PlaywrightBlocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "playwright" or fullname.startswith("playwright."):
            raise ImportError("playwright disabled in offline tests")


class _FakePlaywrightObject:
    def __init__(self, name, log):
        self._name = name
        self._log = log

    def __call__(self, *args, **kwargs):
        self._log.append((self._name, args, kwargs))
        return _FakePlaywrightObject(f"{self._name}()", self._log)

    def __getattr__(self, attr):
        return _FakePlaywrightObject(f"{self._name}.{attr}", self._log)

    def __enter__(self):
        self._log.append((f"{self._name}.__enter__", (), {}))
        return self

    def __exit__(self, *exc):
        self._log.append((f"{self._name}.__exit__", exc, {}))
        return False


@pytest.fixture
def no_playwright(monkeypatch):
    blocker = _PlaywrightBlocker()
    sys.meta_path.insert(0, blocker)
    for name in list(sys.modules):
        if name == "playwright" or name.startswith("playwright."):
            monkeypatch.delitem(sys.modules, name)
    yield
    sys.meta_path.remove(blocker)


@pytest.fixture
def fake_playwright(monkeypatch):
    log = []
    root = types.ModuleType("playwright")
    sync_api = types.ModuleType("playwright.sync_api")
    async_api = types.ModuleType("playwright.async_api")
    sync_api.sync_playwright = lambda: _FakePlaywrightObject("sync_playwright()", log)
    async_api.async_playwright = lambda: _FakePlaywrightObject("async_playwright()", log)
    root.sync_api = sync_api
    root.async_api = async_api
    monkeypatch.setitem(sys.modules, "playwright", root)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    monkeypatch.setitem(sys.modules, "playwright.async_api", async_api)
    return log


# --- Behaviour 3: navigate only to the supplied cloak URL ------------------


def test_observe_urls_opens_exactly_the_supplied_cloak_url():
    adapter = FakeAdapter(events=[_event(FINAL)])
    observe_urls(CliArgs((A,), 120), adapter)
    assert [c for c in adapter.log if c[0] == "open"] == [("open", A)]


def test_observe_urls_uses_no_other_browser_operation():
    adapter = FakeAdapter(events=[_event(FINAL)])
    observe_urls(CliArgs((A,), 120), adapter)
    assert {c[0] for c in adapter.log} <= {"open", "wait", "close_page", "close"}


# --- Behaviour 5: observed reporting ---------------------------------------


def test_observe_urls_reports_only_the_selected_url_as_observed():
    adapter = FakeAdapter(events=[_event(FINAL)])
    results = observe_urls(CliArgs((A,), 120), adapter)
    assert len(results) == 1
    result = results[0]
    assert isinstance(result, ObserveResult)
    assert result.input_url == A
    assert result.status == "observed"
    assert result.observed_url == FINAL


def test_observe_urls_accepts_qualifying_popup_event():
    adapter = FakeAdapter(events=[_event(FINAL, page_id="popup-1")])
    results = observe_urls(CliArgs((A,), 120), adapter)
    assert results[0].status == "observed"
    assert results[0].observed_url == FINAL


def test_popup_and_deadline_are_observable_in_result():
    popup_url = "https://example.org/popup-final"
    adapter = FakeAdapter(events=[_event(popup_url, page_id="popup-1"), None])
    results = observe_urls(CliArgs((A, B), 1), adapter)

    assert [r.input_url for r in results] == [A, B]
    assert results[0].status == "observed"
    assert results[0].observed_url == popup_url
    assert results[1].status == "timeout"
    assert results[1].observed_url is None
    assert isinstance(results[1].detail, str) and results[1].detail.strip()


# --- Behaviour 6: timeout, configured wait, no retry -----------------------


def test_observe_urls_waits_once_with_the_configured_timeout():
    adapter = FakeAdapter()
    observe_urls(CliArgs((A,), 7), adapter)
    assert [c for c in adapter.log if c[0] == "wait"] == [("wait", 7)]


def test_observe_urls_makes_exactly_one_wait_call_per_link():
    urls = (A, B, "https://search.brave.com/go/v1/C")
    adapter = FakeAdapter(events=[None, _event(FINAL), None])
    observe_urls(CliArgs(urls, 9), adapter)
    assert [c for c in adapter.log if c[0] == "wait"] == [
        ("wait", 9),
        ("wait", 9),
        ("wait", 9),
    ]
    assert sum(1 for c in adapter.log if c[0] == "open") == 3


def test_observe_urls_returns_timeout_status_when_wait_expires():
    adapter = FakeAdapter()
    results = observe_urls(CliArgs((A,), 120), adapter)
    result = results[0]
    assert result.status == "timeout"
    assert result.observed_url is None
    assert isinstance(result.detail, str) and result.detail.strip()
    # The contract requires a detail explaining the wait; it fixes no wording.


def test_observe_urls_does_not_retry_after_timeout():
    adapter = FakeAdapter()
    observe_urls(CliArgs((A,), 120), adapter)
    assert sum(1 for c in adapter.log if c[0] == "open") == 1
    assert sum(1 for c in adapter.log if c[0] == "wait") == 1


# --- Behaviour 7: blocked conditions ---------------------------------------


@pytest.mark.parametrize(
    "reason",
    [
        "page closed",
        "page crashed",
        "download started",
        "navigation failed",
    ],
)
def test_observe_urls_returns_blocked_for_browser_failures(reason):
    adapter = FakeAdapter(errors={0: _blocked(reason)})
    results = observe_urls(CliArgs((A,), 120), adapter)
    result = results[0]
    assert result.status == "blocked"
    assert result.observed_url is None
    assert isinstance(result.detail, str) and result.detail.strip()
    # The contract fixes no particular wording for the recorded reason.


def test_navigation_blocked_error_does_not_escape_observe_urls():
    adapter = FakeAdapter(errors={0: _blocked("page closed")})
    # The typed signal must be converted to a status, never re-raised.
    results = observe_urls(CliArgs((A,), 120), adapter)
    assert results[0].status == "blocked"


def test_observe_urls_returns_blocked_when_flow_ends_on_same_host():
    adapter = FakeAdapter(events=[_event("https://search.brave.com/elsewhere")])
    results = observe_urls(CliArgs((A,), 120), adapter)
    result = results[0]
    assert result.status == "blocked"
    assert result.observed_url is None
    assert isinstance(result.detail, str) and result.detail.strip()


@pytest.mark.parametrize(
    "event",
    [
        _event("about:blank"),
        _event("file:///tmp/x"),
        _event("data:text/html,x"),
        _event("chrome://settings"),
        _event("https://example.org/subframe", frame_is_main=False),
    ],
)
def test_observe_urls_blocks_nonqualifying_post_open_events(event):
    adapter = FakeAdapter(events=[event])
    results = observe_urls(CliArgs((A,), 120), adapter)
    result = results[0]
    assert result.status == "blocked"
    assert result.observed_url is None
    assert isinstance(result.detail, str) and result.detail.strip()


def test_observe_urls_does_not_retry_after_block():
    adapter = FakeAdapter(errors={0: _blocked("page closed")})
    observe_urls(CliArgs((A,), 120), adapter)
    assert sum(1 for c in adapter.log if c[0] == "open") == 1
    assert sum(1 for c in adapter.log if c[0] == "wait") == 1


# --- Behaviour 8: order and continuation -----------------------------------


def test_observe_urls_preserves_order_and_continues_after_timeout_and_block():
    adapter = FakeAdapter(
        events=[None, _event(FINAL), None],
        errors={2: _blocked("download started")},
    )
    results = observe_urls(CliArgs((A, B, "https://search.brave.com/go/v1/C"), 120), adapter)
    assert [r.input_url for r in results] == [
        A,
        B,
        "https://search.brave.com/go/v1/C",
    ]
    assert [r.status for r in results] == ["timeout", "observed", "blocked"]
    assert [r.observed_url for r in results] == [None, FINAL, None]


def test_observe_does_not_restart_browser_within_a_run(event_playwright):
    event_playwright.plans.append({"dual_nav": [("main", FINAL)]})
    event_playwright.plans.append({"dual_nav": [("main", SECOND)]})
    adapter = observe_module.create_browser_adapter()

    results = observe_urls(CliArgs((A, B), 1), adapter)

    assert [r.status for r in results] == ["observed", "observed"]
    assert [r.observed_url for r in results] == [FINAL, SECOND]
    log = event_playwright.log
    # One browser and one fresh context for the whole run, not one per link.
    assert sum(1 for c in log if c[0] == "launch") == 1
    assert sum(1 for c in log if c[0] == "new_context") == 1
    assert [c for c in log if c[0] == "goto"] == [
        ("goto", "page0", A),
        ("goto", "page1", B),
    ]
    adapter.close()


# --- Behaviour 9: cleanup in finally ---------------------------------------


def test_observe_urls_closes_page_and_browser_on_success():
    adapter = FakeAdapter(events=[_event(FINAL)])
    observe_urls(CliArgs((A,), 120), adapter)
    assert [c[1] for c in adapter.log if c[0] == "close_page"] == ["p0"]
    assert sum(1 for c in adapter.log if c[0] == "close") == 1


def test_observe_urls_closes_each_page_and_browser_after_failures():
    adapter = FakeAdapter(events=[None], errors={1: _blocked("page crashed")})
    observe_urls(CliArgs((A, B), 120), adapter)
    assert [c[1] for c in adapter.log if c[0] == "close_page"] == ["p0", "p1"]
    assert sum(1 for c in adapter.log if c[0] == "close") == 1


def test_observe_urls_closes_browser_when_wait_is_interrupted():
    adapter = FakeAdapter(errors={0: KeyboardInterrupt()})
    with pytest.raises(KeyboardInterrupt):
        observe_urls(CliArgs((A,), 120), adapter)
    assert sum(1 for c in adapter.log if c[0] == "close") == 1


# --- Behaviour 2: lazy import, visible fresh browser, launch failure --------


def test_import_without_playwright_succeeds_and_main_exits_3_on_launch_failure():
    code = textwrap.dedent(
        """
        import sys

        class Blocker:
            def find_spec(self, fullname, path=None, target=None):
                if fullname == 'playwright' or fullname.startswith('playwright.'):
                    raise ImportError('playwright disabled')

        sys.meta_path.insert(0, Blocker())
        import brave_url_decloak.observe as observe  # must not need Playwright
        assert observe.main(('/go/v1/TOKEN',)) == 3
        """
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_visible_chrome_launch_kwargs_exclude_user_data_dir(monkeypatch, fake_playwright):
    monkeypatch.setattr(observe_module, "observe_urls", lambda args, browser: [])
    assert observe_module.main((A,)) == 0
    launches = [c for c in fake_playwright if "launch" in c[0]]
    assert launches
    assert any(kwargs.get("headless") is False for _, _, kwargs in launches)
    assert any(
        kwargs.get("channel") == "chrome" or kwargs.get("executable_path")
        for _, _, kwargs in launches
    )
    assert any("new_context" in call[0] for call in fake_playwright)
    assert not any("launch_persistent_context" in c[0] for c in fake_playwright)
    assert not any("connect_over_cdp" in c[0] for c in fake_playwright)
    # A fresh context only: no persistent profile passed at launch time.
    for _, args, kwargs in launches:
        assert "user_data_dir" not in kwargs
        assert "user-data-dir" not in " ".join(str(a) for a in args)


def test_observe_navigates_once_with_the_exact_supplied_url(fake_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    adapter.close_page(page_id)
    adapter.close()

    gotos = [
        c for c in fake_playwright if c[0].rsplit(".", 1)[-1] == "goto"
    ]
    assert len(gotos) == 1
    # The single navigation target equals the supplied URL exactly.
    _, args, kwargs = gotos[0]
    assert A in [str(v) for v in args] + [str(v) for v in kwargs.values()]

    forbidden = (
        "click",
        "evaluate",
        "route",
        "init_script",
        "script_tag",
        "style_tag",
        "set_content",
        "inject",
        "query_selector",
        "content",
        "target",
    )
    assert not [c for c in fake_playwright if any(t in c[0] for t in forbidden)]

    closes = [
        c for c in fake_playwright if c[0].rsplit(".", 1)[-1] == "close"
    ]
    assert any("new_context" in c[0] for c in closes)
    assert any("launch" in c[0] for c in closes)


def test_create_browser_adapter_translates_missing_playwright_to_browser_unavailable(
    no_playwright,
):
    with pytest.raises(BrowserUnavailableError):
        observe_module.create_browser_adapter()


def test_create_browser_adapter_translates_launch_failure_to_browser_unavailable(
    monkeypatch,
):
    class LaunchFailure:
        def __getattr__(self, attr):
            if attr == "launch":

                def launch(*args, **kwargs):
                    raise OSError("Chrome could not start")

                return launch
            return self

        def __call__(self, *args, **kwargs):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    root = types.ModuleType("playwright")
    sync_api = types.ModuleType("playwright.sync_api")
    async_api = types.ModuleType("playwright.async_api")
    sync_api.sync_playwright = lambda: LaunchFailure()
    async_api.async_playwright = lambda: LaunchFailure()
    root.sync_api = sync_api
    root.async_api = async_api
    monkeypatch.setitem(sys.modules, "playwright", root)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    monkeypatch.setitem(sys.modules, "playwright.async_api", async_api)

    with pytest.raises(BrowserUnavailableError):
        observe_module.create_browser_adapter()


class _NewContextFailureBrowser:
    """Browser-shaped fake: new_context fails, close still succeeds."""

    def __getattr__(self, attr):
        if attr == "new_context":

            def new_context(*args, **kwargs):
                raise OSError("cannot create a fresh context")

            return new_context
        if attr == "close":
            return lambda *args, **kwargs: None
        return self


class _NewContextFailurePlaywright:
    """Playwright-shaped fake: import and launch work, context creation fails."""

    def __getattr__(self, attr):
        return self

    def launch(self, *args, **kwargs):
        return _NewContextFailureBrowser()

    def __call__(self, *args, **kwargs):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _install_new_context_failure(monkeypatch):
    fake = _NewContextFailurePlaywright()
    root = types.ModuleType("playwright")
    sync_api = types.ModuleType("playwright.sync_api")
    async_api = types.ModuleType("playwright.async_api")
    sync_api.sync_playwright = lambda: fake
    async_api.async_playwright = lambda: fake
    root.sync_api = sync_api
    root.async_api = async_api
    monkeypatch.setitem(sys.modules, "playwright", root)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    monkeypatch.setitem(sys.modules, "playwright.async_api", async_api)


def test_create_browser_adapter_translates_new_context_failure_to_browser_unavailable(
    monkeypatch,
):
    _install_new_context_failure(monkeypatch)
    with pytest.raises(BrowserUnavailableError):
        observe_module.create_browser_adapter()


def test_main_exits_3_when_new_context_fails(monkeypatch):
    _install_new_context_failure(monkeypatch)
    assert observe_module.main((A,)) == 3


def test_main_exits_3_when_browser_unavailable_error_is_raised(monkeypatch):
    def unavailable():
        raise BrowserUnavailableError("Chrome could not start")

    monkeypatch.setattr(observe_module, "create_browser_adapter", unavailable)
    assert observe_module.main((A,)) == 3


def test_main_does_not_create_browser_adapter_on_cli_input_error(
    monkeypatch, no_playwright
):
    def fail():
        raise AssertionError("create_browser_adapter must not be called for bad args")

    monkeypatch.setattr(observe_module, "create_browser_adapter", fail)
    assert observe_module.main(()) == 2


def test_main_uses_replaced_create_browser_adapter_at_call_time(monkeypatch):
    calls = []
    adapter = FakeAdapter(events=[_event(FINAL)])

    def replacement():
        calls.append("factory")
        return adapter

    monkeypatch.setattr(observe_module, "create_browser_adapter", replacement)
    monkeypatch.setattr(observe_module, "observe_urls", lambda args, browser: [])
    assert observe_module.main((A,)) == 0
    assert calls == ["factory"]


def test_main_uses_replaced_observe_urls_at_call_time(monkeypatch):
    seen = []
    adapter = object()
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: adapter)

    def replacement(args, browser):
        seen.append((args, browser))
        return [ObserveResult(A, "observed", FINAL, None)]

    monkeypatch.setattr(observe_module, "observe_urls", replacement)
    assert observe_module.main((A,)) == 0
    assert len(seen) == 1
    assert seen[0][0] == CliArgs((A,), 120)
    assert seen[0][1] is adapter


# --- Behaviour 8: exit codes -------------------------------------------------


@pytest.mark.parametrize("argv", [(), ("https://evil.example/go/v1/T",), (A, A, A, A)])
def test_main_exits_2_on_cli_input_error(argv, no_playwright):
    assert observe_module.main(argv) == 2


def test_main_exits_0_when_every_link_is_observed(monkeypatch):
    instance, _ = scripted_adapter_factory([_event(FINAL)])
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: instance)
    assert observe_module.main((A,)) == 0


def test_main_exits_1_when_a_link_times_out(monkeypatch):
    instance, _ = scripted_adapter_factory([None])
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: instance)
    assert observe_module.main((A,)) == 1


def test_main_exits_1_when_one_link_is_blocked_and_another_observed(monkeypatch, capsys):
    reason = "page closed"

    def make_adapter():
        return FakeAdapter(errors={0: _blocked(reason)}, events=[None, _event(FINAL)])

    monkeypatch.setattr(observe_module, "create_browser_adapter", make_adapter)
    assert observe_module.main((A, B)) == 1
    # Expected stdout uses the fixed template plus the injected reason; it is
    # never derived by calling observe_urls a second time for its own detail.
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("1. blocked: ")
    assert lines[0][len("1. blocked: ") :].strip()
    assert lines[1] == observed_line(2, FINAL)


# --- Output: exact one-line templates ---------------------------------------


def test_main_prints_exact_observed_line(monkeypatch, capsys):
    adapter = FakeAdapter(events=[_event(FINAL)])
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: adapter)
    assert observe_module.main((A,)) == 0
    assert capsys.readouterr().out == observed_line(1, FINAL) + "\n"


def test_main_prints_exact_timeout_line_for_detail(monkeypatch, capsys):
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: object())
    monkeypatch.setattr(
        observe_module,
        "observe_urls",
        lambda args, browser: [ObserveResult(A, "timeout", None, "wait expired")],
    )
    assert observe_module.main((A,)) == 1
    assert capsys.readouterr().out == timeout_line(1, "wait expired") + "\n"


def test_main_prints_exact_blocked_line_for_detail(monkeypatch, capsys):
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: object())
    monkeypatch.setattr(
        observe_module,
        "observe_urls",
        lambda args, browser: [ObserveResult(A, "blocked", None, "page closed")],
    )
    assert observe_module.main((A,)) == 1
    assert capsys.readouterr().out == blocked_line(1, "page closed") + "\n"


def test_main_prints_real_observe_blocked_detail(monkeypatch, capsys):
    reason = "page closed"

    def make_adapter():
        return FakeAdapter(errors={0: _blocked(reason)})

    monkeypatch.setattr(observe_module, "create_browser_adapter", make_adapter)
    assert observe_module.main((A,)) == 1
    out = capsys.readouterr().out
    assert out.endswith("\n") and out.count("\n") == 1
    line = out.rstrip("\n")
    assert line.startswith("1. blocked: ")
    assert line[len("1. blocked: ") :].strip()


def test_main_prints_real_observe_timeout_detail(monkeypatch, capsys):
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: FakeAdapter())
    assert observe_module.main((A,)) == 1
    out = capsys.readouterr().out
    assert out.endswith("\n") and out.count("\n") == 1
    line = out.rstrip("\n")
    assert line.startswith("1. timeout: ")
    assert line[len("1. timeout: ") :].strip()


def test_main_prints_one_exact_line_per_result_in_input_order(monkeypatch, capsys):
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: object())
    monkeypatch.setattr(
        observe_module,
        "observe_urls",
        lambda args, browser: [
            ObserveResult(A, "blocked", None, "download started"),
            ObserveResult(B, "observed", FINAL, None),
            ObserveResult(
                "https://search.brave.com/go/v1/C", "timeout", None, "wait expired"
            ),
        ],
    )
    assert observe_module.main((A, B, "https://search.brave.com/go/v1/C")) == 1
    assert capsys.readouterr().out == "\n".join(
        [
            blocked_line(1, "download started"),
            observed_line(2, FINAL),
            timeout_line(3, "wait expired"),
        ]
    ) + "\n"


# --- Behaviour 9: Ctrl-C partial results and cleanup ------------------------


def test_main_exits_130_and_closes_browser_on_ctrl_c(monkeypatch, capsys):
    instance, made = scripted_adapter_factory(
        [_event(FINAL)], errors={1: KeyboardInterrupt()}
    )
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: instance)
    assert observe_module.main((A, B)) == 130
    assert made and all(
        sum(1 for c in instance.log if c[0] == "close") == 1 for instance in made
    )
    # Both links opened a page; both pages are closed exactly once, including
    # the in-flight one whose result is never printed.
    assert sum(1 for c in made[0].log if c[0] == "open") == 2
    assert sum(1 for c in made[0].log if c[0] == "close_page") == 2
    captured = capsys.readouterr()
    assert captured.out.splitlines() == [observed_line(1, FINAL)]


def test_main_prints_only_completed_lines_in_input_order_on_ctrl_c(monkeypatch, capsys):
    instance, made = scripted_adapter_factory(
        [_event(FINAL), _event(SECOND)], errors={2: KeyboardInterrupt()}
    )
    monkeypatch.setattr(observe_module, "create_browser_adapter", lambda: instance)
    assert observe_module.main((A, B, "https://search.brave.com/go/v1/C")) == 130
    assert made and all(
        sum(1 for c in instance.log if c[0] == "close") == 1 for instance in made
    )
    # Three links opened pages; each page closes exactly once even though the
    # third (interrupted) link produces no output line.
    assert sum(1 for c in made[0].log if c[0] == "open") == 3
    assert sum(1 for c in made[0].log if c[0] == "close_page") == 3
    assert capsys.readouterr().out.splitlines() == [
        observed_line(1, FINAL),
        observed_line(2, SECOND),
    ]


# --- Black-box Playwright event fakes ---------------------------------------
#
# These objects expose only the public Playwright sync-API shape that a caller
# can observe: Browser/Context/Page/Frame, .on(), .wait_for_event(), .goto(),
# .url, .main_frame and .close().  They drive the real adapter produced by the
# public create_browser_adapter() factory; no implementation detail is touched.


class FakePlaywrightError(Exception):
    """Playwright-shaped base error exposed on playwright.sync_api."""


class FakeTimeoutError(FakePlaywrightError):
    """Raised by a fake wait_for_event when no event arrives in a time slice."""


class FakeFrame:
    """Frame-shaped object: a public .url and main-frame identity."""

    def __init__(self, page, url, is_main=True):
        self.page = page
        self.url = url
        self.is_main_frame = is_main


class FakeDownload:
    """Download-shaped argument passed to a Playwright 'download' callback."""

    def __init__(self, url="https://files.example/cloak.zip", filename="cloak.zip"):
        self.url = url
        self.suggested_filename = filename

    def path(self):
        return "/tmp/cloak.zip"


class EventPage:
    """Page-shaped fake with scriptable post-open navigations and callbacks."""

    def __init__(self, name, context, plan):
        self.name = name
        self.context = context
        self.main_frame = FakeFrame(self, "about:blank")
        self._handlers = {}
        self._navigations = deque(plan.get("nav", []))
        self._blocks = deque(plan.get("blocks", []))
        self._timed = deque()
        self._goto_error = plan.get("goto_error")
        self.closed = False
        self.waits = []

    @property
    def url(self):
        return self.main_frame.url

    def on(self, event, handler):
        self.context.log.append(("on_page", self.name, event))
        self._handlers.setdefault(event, []).append(handler)

    def goto(self, url):
        # A real cloak-page load fires here, before any wait begins.
        self.context.log.append(("goto", self.name, url))
        if self._goto_error:
            raise FakePlaywrightError(self._goto_error)
        self.main_frame.url = url

    def queue_main(self, url):
        """Queue a post-open main-frame navigation for a later wait."""
        self._navigations.append(("main", url))

    def queue_sub(self, url):
        """Queue a post-open subframe navigation for a later wait."""
        self._navigations.append(("sub", url))

    def queue_sub_dual(self, url):
        """Queue a subframe nav through both observable channels."""
        self._navigations.append(("sub", url))
        self._blocks.append(("framenavigated", (FakeFrame(self, url, is_main=False),)))

    def queue_block(self, kind, *args):
        """Queue a Playwright callback with its real event arguments."""
        self._blocks.append((kind, args))

    def queue_main_dual(self, url):
        """Queue a main-frame nav through BOTH Playwright-shaped channels.

        The same navigation is delivered to registered navigation listeners
        and returned by a wait call, so these tests keep working whether the
        adapter listens to callbacks or polls for externally visible events.
        No particular Playwright event name is required.
        """
        self._navigations.append(("main", url))
        self._blocks.append(("framenavigated", (FakeFrame(self, url, is_main=True),)))

    def queue_main_after(self, delay_s, url, *, dual=True):
        """Schedule a main-frame nav at ``delay_s`` seconds from now.

        The clock is the test's own monotonic clock. Delivery uses the same
        externally observable channels as an immediate navigation.
        """
        due = time.monotonic() + delay_s
        self._timed.append((due, "nav", ("main", url)))
        if dual:
            self._timed.append(
                (due, "block", ("framenavigated", (FakeFrame(self, url, is_main=True),)))
            )

    def fire(self, kind, *args):
        self.context.log.append(("emit", self.name, kind))
        for handler in list(self._handlers.get(kind, [])):
            handler(*args)

    def wait_for_event(self, event, timeout=None):
        self.waits.append((event, timeout))
        self.context.log.append(("wait", self.name, event, timeout))
        # A fake time slice is bounded so the loop cannot spin hot, and never
        # sleeps past the next scheduled navigation.
        budget = min(float(timeout or 100) / 1000.0, 0.01)
        if self._timed:
            budget = min(budget, max(0.0, self._timed[0][0] - time.monotonic()))
        time.sleep(budget)
        # Deliver any due scheduled event first, then immediate ones. A frame
        # returned by a wait and a registered callback are both externally
        # observable; the fake makes no assumption about the event name used.
        if self._timed and self._timed[0][0] <= time.monotonic():
            _, channel, payload = self._timed.popleft()
            if channel == "block":
                kind, args = payload
                self.fire(kind, *args)
                raise FakeTimeoutError("blocking event delivered")
            kind, url = payload
            if kind == "main":
                self.main_frame.url = url
                return self.main_frame
            return FakeFrame(self, url, is_main=False)
        if self._navigations:
            kind, url = self._navigations.popleft()
            if kind == "main":
                self.main_frame.url = url
                return self.main_frame
            return FakeFrame(self, url, is_main=False)
        if self._blocks:
            kind, args = self._blocks.popleft()
            self.fire(kind, *args)
            raise FakeTimeoutError("blocking event delivered")
        raise FakeTimeoutError("no event in this slice")

    def close(self):
        self.context.log.append(("close_page", self.name))
        self.closed = True


class EventContext:
    """Context-shaped fake: creates pages and delivers popup ('page') events."""

    def __init__(self, log, plans):
        self.log = log
        self.plans = deque(plans)
        self.pages = []
        self._handlers = {}

    def on(self, event, handler):
        self.log.append(("on_context", event))
        self._handlers.setdefault(event, []).append(handler)

    def new_page(self):
        plan = self.plans.popleft() if self.plans else {}
        page = EventPage(f"page{len(self.pages)}", self, plan)
        self.pages.append(page)
        self.log.append(("new_page", page.name))
        for kind, url in plan.get("dual_nav", []):
            if kind == "sub":
                page.queue_sub_dual(url)
            else:
                page.queue_main_dual(url)
        return page

    def add_popup(self, plan=None):
        count = sum(1 for p in self.pages if p.name.startswith("popup"))
        page = EventPage(f"popup{count}", self, plan or {})
        self.pages.append(page)
        self.log.append(("popup_opened", page.name))
        for handler in list(self._handlers.get("page", [])):
            handler(page)
        return page

    def close(self):
        self.log.append(("close_context",))


class EventBrowser:
    def __init__(self, context, log):
        self.context = context
        self.log = log

    def new_context(self):
        self.log.append(("new_context",))
        return self.context

    def close(self):
        self.log.append(("close_browser",))


class EventChromium:
    def __init__(self, browser, log):
        self.browser = browser
        self.log = log

    def launch(self, **kwargs):
        self.log.append(("launch", kwargs))
        return self.browser


class EventPlaywright:
    def __init__(self, chromium, log):
        self.chromium = chromium
        self.log = log

    def __enter__(self):
        self.log.append(("enter_playwright",))
        return self

    def __exit__(self, *exc):
        self.log.append(("exit_playwright", exc))
        return False


# A stable indirection: even if a lazy import was cached by an earlier test,
# the factory still reaches the playwright instance installed for this test.
_event_pw = None


def _current_sync_playwright():
    return _event_pw


@pytest.fixture
def event_playwright(monkeypatch):
    log = []
    context = EventContext(log, [])
    browser = EventBrowser(context, log)
    chromium = EventChromium(browser, log)
    playwright = EventPlaywright(chromium, log)
    monkeypatch.setattr(sys.modules[__name__], "_event_pw", playwright, raising=False)

    root = types.ModuleType("playwright")
    sync_api = types.ModuleType("playwright.sync_api")
    async_api = types.ModuleType("playwright.async_api")
    sync_api.Error = FakePlaywrightError
    sync_api.TimeoutError = FakeTimeoutError
    async_api.Error = FakePlaywrightError
    async_api.TimeoutError = FakeTimeoutError
    sync_api.sync_playwright = _current_sync_playwright
    async_api.async_playwright = _current_sync_playwright
    root.sync_api = sync_api
    root.async_api = async_api
    monkeypatch.setitem(sys.modules, "playwright", root)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)
    monkeypatch.setitem(sys.modules, "playwright.async_api", async_api)
    return context


# --- Event-driven adapter behaviour (contract 2, 4, 7, 9) -------------------


def test_real_adapter_reports_post_open_main_frame_navigation(event_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_main(FINAL)

    event = adapter.wait_for_external_url(1)

    assert event is not None
    assert (event.page_id, event.frame_is_main, event.url) == (page_id, True, FINAL)
    adapter.close_page(event.page_id)
    adapter.close()


def test_real_adapter_raises_blocked_on_page_close_callback(event_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_block("close")  # Playwright fires 'close' with no arguments

    with pytest.raises(observe_module.NavigationBlockedError):
        adapter.wait_for_external_url(1)

    adapter.close_page(page_id)
    adapter.close()
    assert page.closed
    assert ("close_context",) in event_playwright.log
    assert ("close_browser",) in event_playwright.log


@pytest.mark.parametrize(
    "kind,args",
    [
        ("crash", ()),
        ("download", (FakeDownload(),)),
    ],
)
def test_real_adapter_raises_blocked_on_crash_and_download_callbacks(
    event_playwright, kind, args
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    event_playwright.pages[-1].queue_block(kind, *args)

    with pytest.raises(observe_module.NavigationBlockedError):
        adapter.wait_for_external_url(1)

    adapter.close_page(page_id)
    adapter.close()


def test_real_adapter_popup_navigation_is_attributed_to_its_popup(event_playwright):
    adapter = observe_module.create_browser_adapter()
    main_page_id = adapter.open(A)
    main_page = event_playwright.pages[-1]
    popup = event_playwright.add_popup()
    popup.queue_main(FINAL)

    event = adapter.wait_for_external_url(1)

    assert event is not None
    assert event.url == FINAL
    assert event.page_id != main_page_id
    adapter.close_page(event.page_id)
    assert popup.closed
    assert not main_page.closed
    adapter.close()


def test_real_adapter_ignores_subframe_but_accepts_later_main_frame(event_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_sub("https://example.org/subframe")
    page.queue_main(FINAL)

    event = adapter.wait_for_external_url(1)

    assert event is not None
    assert (event.frame_is_main, event.url) == (True, FINAL)
    adapter.close_page(event.page_id)
    adapter.close()


def test_real_adapter_does_not_report_the_initial_cloak_load(event_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    assert event_playwright.pages[-1].main_frame.url == A

    result = adapter.wait_for_external_url(1)

    assert result is None  # not a NavEvent for the cloak page
    adapter.close_page(page_id)
    adapter.close()


def test_real_adapter_honors_deadline_while_watching_page_and_popup(event_playwright):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    main_page = event_playwright.pages[-1]
    popup = event_playwright.add_popup()

    started = time.monotonic()
    result = adapter.wait_for_external_url(1)
    elapsed = time.monotonic() - started

    assert result is None
    assert elapsed >= 0.7  # None must not arrive before the configured deadline
    assert elapsed <= 1 + TIMEOUT_TOLERANCE  # nor past it, beyond scheduling slack
    assert main_page.waits and popup.waits  # both the page and its popup are watched
    adapter.close_page(page_id)
    adapter.close()


def test_real_adapter_blocked_link_does_not_poison_the_next_link(event_playwright):
    event_playwright.plans.append({"blocks": [("close", ())]})
    event_playwright.plans.append({"nav": [("main", FINAL)]})
    adapter = observe_module.create_browser_adapter()

    results = observe_urls(CliArgs((A, B), 1), adapter)

    assert [r.status for r in results] == ["blocked", "observed"]
    assert [r.observed_url for r in results] == [None, FINAL]
    assert [c for c in event_playwright.log if c[0] == "goto"] == [
        ("goto", "page0", A),
        ("goto", "page1", B),
    ]
    assert all(page.closed for page in event_playwright.pages)
    adapter.close()


# --- Fixed 1.5 s settle window (Behaviour 6), fake-only ---------------------


def test_real_adapter_returns_last_qualifying_event_in_fixed_settle_window(
    event_playwright,
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_main_dual(FINAL)
    page.queue_main_dual(SECOND)

    event = adapter.wait_for_external_url(2)

    assert event is not None
    assert (event.page_id, event.frame_is_main, event.url) == (page_id, True, SECOND)
    adapter.close_page(event.page_id)
    adapter.close()


@pytest.mark.parametrize(
    "timeout_s,low,high",
    [
        (3, 1.45, 1.7),  # uncapped: the fixed 1.5 s settle, not the full timeout
        (1, 0.9, 1.3),  # capped: min(1.5 s, remaining) ends at the deadline
    ],
)
def test_settle_is_fixed_1_5s_capped_by_remaining_deadline(
    event_playwright, timeout_s, low, high
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    event_playwright.pages[-1].queue_main_dual(FINAL)

    started = time.monotonic()
    event = adapter.wait_for_external_url(timeout_s)
    elapsed = time.monotonic() - started

    assert event is not None
    assert event.url == FINAL
    assert low <= elapsed < high
    adapter.close_page(event.page_id)
    adapter.close()


def test_real_adapter_later_nonqualifying_event_does_not_replace_candidate(
    event_playwright,
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_main_dual(FINAL)
    page.queue_main_dual("about:blank")
    page.queue_main_dual("https://search.brave.com/elsewhere")

    event = adapter.wait_for_external_url(2)

    assert event is not None
    assert (event.frame_is_main, event.url) == (True, FINAL)
    adapter.close_page(event.page_id)
    adapter.close()


def test_real_adapter_block_event_during_settle_still_raises_typed_blocked(
    event_playwright,
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_main_dual(FINAL)
    page.queue_block("crash")

    with pytest.raises(observe_module.NavigationBlockedError):
        adapter.wait_for_external_url(2)

    adapter.close_page(page_id)
    adapter.close()


# --- Critic gaps: deadline, settle anchor, bounded timeout, nonqualifying ----


def test_late_candidate_before_deadline_is_returned_within_remaining_time(
    event_playwright,
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    # The qualifying event arrives at 0.9 s of a 1 s wait: late, but before
    # the deadline. No after-deadline behaviour is asserted here.
    event_playwright.pages[-1].queue_main_after(0.9, FINAL)

    started = time.monotonic()
    event = adapter.wait_for_external_url(1)
    elapsed = time.monotonic() - started

    assert event is not None
    assert (event.page_id, event.frame_is_main, event.url) == (page_id, True, FINAL)
    assert elapsed >= 0.88  # the candidate really arrived near the end of the wait
    # Returned within the remaining time, not after a fresh 1.5 s settle.
    assert elapsed <= 1 + TIMEOUT_TOLERANCE
    adapter.close_page(event.page_id)
    adapter.close()


def test_real_adapter_settle_window_is_not_restarted_by_later_qualifying_event(
    event_playwright,
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    page.queue_main_dual(FINAL)
    # Past first+1.5 s, yet inside a window restarted at the second event
    # (which would run until about 3.7 s and would return SECOND). Keeping
    # this well past the settle also stops a correct 1.5 s settle racing it.
    page.queue_main_after(2.2, SECOND)

    started = time.monotonic()
    event = adapter.wait_for_external_url(4)
    elapsed = time.monotonic() - started

    assert event is not None
    assert event.url == FINAL
    assert 1.4 <= elapsed < 2.0
    adapter.close_page(event.page_id)
    adapter.close()


@pytest.mark.parametrize(
    "kind,url",
    [
        ("main", "https://search.brave.com/elsewhere"),
        ("main", "about:blank"),
        ("main", "file:///tmp/x"),
        ("sub", "https://example.org/subframe"),
    ],
)
def test_real_adapter_returns_nonqualifying_post_open_event_without_candidate(
    event_playwright, kind, url
):
    adapter = observe_module.create_browser_adapter()
    page_id = adapter.open(A)
    page = event_playwright.pages[-1]
    if kind == "sub":
        page.queue_sub_dual(url)
    else:
        page.queue_main_dual(url)

    event = adapter.wait_for_external_url(1)

    assert event is not None
    assert (event.page_id, event.frame_is_main, event.url) == (
        page_id,
        kind == "main",
        url,
    )
    adapter.close_page(event.page_id)
    adapter.close()


@pytest.mark.parametrize(
    "kind,url",
    [
        ("main", "https://search.brave.com/elsewhere"),
        ("main", "about:blank"),
        ("main", "file:///tmp/x"),
        ("sub", "https://example.org/subframe"),
    ],
)
def test_real_adapter_nonqualifying_only_flow_is_blocked_not_timeout(
    event_playwright, kind, url
):
    event_playwright.plans.append({"dual_nav": [(kind, url)]})
    adapter = observe_module.create_browser_adapter()

    results = observe_urls(CliArgs((A,), 1), adapter)

    assert len(results) == 1
    assert results[0].input_url == A
    assert results[0].status == "blocked"
    assert results[0].observed_url is None
    assert isinstance(results[0].detail, str) and results[0].detail.strip()
    if kind == "sub":
        # The contract explicitly requires the detail to state that only
        # subframe navigation was observed.
        assert "subframe" in results[0].detail.lower()
    adapter.close()


def test_failed_goto_yields_blocked_none_and_next_candidate_observed_during_cleanup(
    event_playwright,
):
    event_playwright.plans.append({"goto_error": "navigation failed"})
    event_playwright.plans.append({"dual_nav": [("main", FINAL)]})
    adapter = observe_module.create_browser_adapter()

    results = observe_urls(CliArgs((A, B), 1), adapter)

    assert [r.input_url for r in results] == [A, B]
    assert results[0].status == "blocked"
    assert results[0].observed_url is None
    assert isinstance(results[0].detail, str) and results[0].detail.strip()
    # The failed link does not stop the following one from being observed.
    assert results[1].status == "observed"
    assert results[1].observed_url == FINAL
    log = event_playwright.log
    assert ("goto", "page0", A) in log
    assert ("goto", "page1", B) in log
    assert ("close_page", "page0") in log
    assert ("close_context",) in log
    assert ("close_browser",) in log
