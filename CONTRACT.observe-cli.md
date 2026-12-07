# Contract: Observe-only Brave cloak CLI (pre-implementation)

Status: a **new, separate CLI scope** authorized by the user. The existing offline
decoder scaffold contract in [`CONTRACT.md`](CONTRACT.md) remains authoritative for the
current package API and is **not** modified by this file. Where they differ, this
document governs only the new `observe` CLI surface; the old API, its contract, and its
tests stay untouched.

Context: a human opens up to three supplied Brave cloak URLs in a **visible** Chrome
window and manually confirms the redirect. This CLI decodes nothing itself. It reports
only the final top-level URL the browser actually navigated to, labeled **observed** —
never canonical, decoded, or verified.

## Promise
A caller can pass one to three Brave cloak URLs to a visible-Chrome CLI and receive, in
input order, the final top-level URL that the human-driven browser reached for each,
labeled `observed`, or an explicit `timeout` / `blocked` status — with no decoding,
clicking, DOM reading, or URL interception by our code. The reported `observed` URL is the
last qualifying navigation committed within a fixed 1.5-second settle window after the
first qualifying external navigation (capped by the remaining configured timeout); see
Behaviour 6.

## Interface
The only boundary tests may touch. Names and signatures below are fixed by the planner;
module layout inside `src/brave_url_decloak/` is an implementation detail. New tests are
fake-only: they drive these names with in-memory doubles, never a real browser or network.

```python
from collections.abc import Sequence
from dataclasses import dataclass

class CliInputError(Exception): ...           # bad args -> exit 2
class BrowserUnavailableError(Exception): ... # launch/env failure -> exit 3
class NavigationBlockedError(Exception): ...  # close/crash/navigation failure/download during wait -> blocked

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
    status: str            # "observed" | "timeout" | "blocked"
    observed_url: str | None
    detail: str | None

class BrowserAdapter:
    def open(self, url: str) -> str: ...                       # returns page_id
    # None only on deadline with no post-open navigation; otherwise the last
    # qualifying NavEvent observed in the fixed 1.5s settle window after the
    # first qualifying external HTTP(S) main-frame nav away from exact host
    # search.brave.com (capped by remaining timeout), or the nonqualifying
    # post-open NavEvent if no qualifying candidate exists; raises
    # NavigationBlockedError on close/crash/navigation failure/download at any time.
    def wait_for_external_url(self, timeout_s: int) -> NavEvent | None: ...
    def close_page(self, page_id: str) -> None: ...
    def close(self) -> None: ...

def normalize_cloak_url(raw: str) -> str: ...
def parse_cli_args(argv: Sequence[str]) -> CliArgs: ...
def select_external_url(events: list[NavEvent]) -> str | None: ...
def observe_urls(args: CliArgs, browser: BrowserAdapter) -> list[ObserveResult]: ...
def create_browser_adapter() -> BrowserAdapter: ...   # public, replaceable; lazy Playwright import + visible Chrome
def main(argv: tuple[str, ...] | None = None) -> int: ...
```

`BrowserAdapter` is the seam the fakes implement. `open` navigates to exactly one supplied
cloak URL and returns a page identifier. `wait_for_external_url(timeout_s)` watches the
opened page **and any popup it spawns** until the deadline. It returns `None` **only** when
the deadline expires with **no post-open `NavEvent` in any frame** (main or subframe);
`None`/`timeout` is reserved exclusively for that case. A post-open `NavEvent` with
`frame_is_main=False` is **nonqualifying** under Behaviour 4 (a subframe navigation is not a
qualifying external main-frame navigation); if no qualifying candidate exists, the adapter
returns that subframe event as-is — **not** `None` — and `observe_urls` records `blocked`
with a `detail` indicating that only subframe navigation was observed. It applies the
Behaviours 4–5 filter
**live** to identify the **first qualifying** external HTTP(S) main-frame navigation away
from **exact** host `search.brave.com`, then keeps watching for a **fixed 1.5-second settle
window** (capped by the remaining timeout) and returns the **last qualifying `NavEvent`
observed inside that window**. More generally, any post-open navigation that is nonqualifying,
with no qualifying candidate, is returned as-is so `observe_urls` records `blocked`. It raises typed
`NavigationBlockedError` for page close/crash, navigation failure, or download **at any time
during the wait**, including the settle window. `select_external_url` applies the filter
rules in Behaviours 4–5 to recorded events and returns the final (last) qualifying URL, or
`None`; in the live path the adapter has already performed this selection, and the pure
function is exercised with canned lists in tests.

`observe_urls(args, browser)` is the **authoritative** orchestration function: it owns the
per-link open/wait/close sequence and makes exactly **one** `wait_for_external_url` call per
link. A returned post-open `NavEvent` is accepted only if it is an external HTTP(S)
navigation under the `select_external_url` filter (same-host, blank, or unsupported-scheme
events are not acceptable); an accepted event — the adapter's last qualifying event from the
settle window — becomes `observed`, while a non-qualifying event becomes `blocked`.
`NavigationBlockedError` becomes `blocked`; a `None` return becomes `timeout`. `observe_urls`
preserves input order and never raises for a per-link timeout or block. `main` is a thin shell: it calls `parse_cli_args`, lazily calls
the public, replaceable `create_browser_adapter()` to obtain the adapter, calls
`observe_urls`, prints the one-line results, and maps statuses to exit codes. Tests may
replace the module attributes `create_browser_adapter` and `observe_urls` before calling
`main`; `main` must look them up at call time, not bind them at import time.

## Behaviours
1. `parse_cli_args` accepts 1–3 positional URL inputs. Accepted forms: absolute HTTPS
   `https://search.brave.com/go/v1/<token>` (raw) and
   `https://search.brave.com/go/v1#<token>` (hash); relative raw/hash forms
   `/go/v1/<token>` and `/go/v1#<token>` normalized by `normalize_cloak_url` to the fixed
   origin `https://search.brave.com`. Any other host, scheme, path, count (0 or >3),
   empty token, or `timeout` outside 1..600 raises `CliInputError`. Default timeout is
   120 seconds.
2. Browser setup is centralized in the public, replaceable factory
   `create_browser_adapter() -> BrowserAdapter`, which `main` invokes **lazily** (only after
   argument validation) and looks up at call time. The factory uses a **lazy Playwright
   import** (importing the package must not require Playwright) and launches a fresh
   **visible** installed Chrome (`headless=False`) with a fresh context. No persistent
   profile, no CDP attach, no reused browser. Import/launch/environment failure raises
   `BrowserUnavailableError` and exits 3.
3. One page per link. Our code navigates **only** to the supplied cloak URL. No clicking,
   `evaluate`, injection, route interception, DOM/target extraction, or navigation to any
   other URL by our code at any point.
4. `select_external_url` considers only **user-driven main-frame** external HTTP(S)
   navigations away from the **exact** host `search.brave.com` (the host is compared exactly;
   only that exact host is same-host). It ignores same-host navigations, `about:blank`,
   unsupported schemes, and the cloak URL itself. Popup navigations count as well as same-page
   navigations. If several events qualify, the last one (the final top-level destination) is
   selected. `wait_for_external_url` applies this same filter live while watching the opened
   page and its popups to start and maintain the settle window (Behaviour 6); the event it
   returns is the last qualifying event observed inside that window.
5. A successful result reports **only** the selected URL via `ObserveResult.observed_url`
   with `status="observed"`. Output is labeled explicitly as observed — never as
   canonical, decoded, or verified. No other URL is reported.
6. Per-link wait uses the configured timeout (default 120, range 1..600) with **no retry**
   and **exactly one `wait_for_external_url` call per link**. `wait_for_external_url` watches
   the opened page and its popups until the deadline. On the **first qualifying** external
   HTTP(S) main-frame navigation away from **exact** host `search.brave.com`, it starts a
   **fixed 1.5-second settle window**, capped by the remaining timeout
   (`min(1.5 s, timeout_s - elapsed)`), and keeps watching during that window; the window is
   anchored to the first qualifying navigation and is **not restarted** by later qualifying
   events. It returns the **last qualifying event observed within that window**: only
   navigations committed (observed) inside this bounded settle window can count as the "last
   observed" URL, and the adapter **does not wait the full configured timeout** after a
   candidate. Nonqualifying navigations during the window are ignored for selection. If the
   deadline expires **before any qualifying external navigation** — and no post-open
   navigation was observed — `wait_for_external_url` returns `None` → `status="timeout"`,
   `observed_url=None`, and a `detail` explaining the wait expired; a post-open navigation
   that is nonqualifying with no qualifying candidate is instead returned as a `NavEvent` and
   recorded `blocked` (Behaviour 7), so the `timeout` path is reached only when no post-open
   navigation was observed. The overall wait never exceeds `timeout_s`.

   **Settle latency note (exact):** every `observed` result is delayed by the fixed **1.5
   seconds** of settle time after the first qualifying navigation (or by the remaining
   configured timeout when that is shorter). This bounded latency is intentional: the CLI
   does not wait the full timeout after a candidate, and it adds no second wait or retry.
7. Page close, crash, navigation failure, or download at **any time during the wait** —
   including before, during, or after the settle window and before or after a candidate —
   makes `wait_for_external_url` raise the typed `NavigationBlockedError`; `observe_urls`
   catches it and records `status="blocked"`, `observed_url=None`, and a `detail` reason. A
   returned post-open `NavEvent` that is **not** an acceptable external HTTP(S) navigation —
   same-host (`search.brave.com` by exact host match), blank/`about:blank`, or an unsupported
   scheme — is likewise recorded as `blocked` with a `detail` reason; this covers the first
   post-open navigation being nonqualifying when no qualifying candidate exists. A post-open
   `NavEvent` with `frame_is_main=False` is **nonqualifying under Behaviour 4**: with no
   qualifying candidate the adapter returns that subframe event as-is (**not** `None`), and
   `observe_urls` records `blocked` with a `detail` stating that only subframe navigation was
   observed. `None`/`timeout` is reserved exclusively for deadline expiry with **no post-open
   `NavEvent` in any frame**. **Once a
   qualifying candidate exists, subsequent nonqualifying navigations do not replace it**:
   the last qualifying event within the settle window still determines `observed`.
   `NavEvent`s recorded **before** the wait begins are the initial cloak-page load and are
   **ignored**. A same-host end-of-flow with no qualifying external navigation is `blocked`.
   There is no fallback path and no second attempt.
8. `observe_urls` preserves input order and continues after each per-link timeout or block.
   `main` exits 0 when all links are `observed`, 1 if any link is `timeout` or `blocked`,
   2 on `CliInputError`, and 3 on `BrowserUnavailableError`.
9. Page, context, and browser are closed in `finally` blocks, including on failures. On
   Ctrl-C (`KeyboardInterrupt`), `main` prints the **completed** one-line results (in input
   order; no line for an in-flight link) and exits 130; partial results are preserved and no
   synthetic result is added for the interrupted link.

## Output (stable one-line format)
`main` prints exactly one human-readable line per input URL, in the same order as
`parse_cli_args` returned them, using these fixed templates (`<index>` is 1-based, matching
input order):

- observed: `<index>. observed: <observed_url> (observed after your confirmation; not canonical, decoded, or verified)`
- timeout:  `<index>. timeout: <detail>`
- blocked:  `<index>. blocked: <detail>`

`<observed_url>` is exactly the URL selected by `select_external_url` — in the live path,
the adapter's last qualifying `NavEvent` from the 1.5-second settle window; the parenthetical
label is fixed text printed verbatim ("observed after your confirmation; not canonical,
decoded, or verified"). `<detail>` is the non-empty reason text in `ObserveResult.detail` for
that status. No additional per-result lines or alternate labels are emitted, and no output
line reports settle timing.

## Examples (input → expected)
| input | expected |
|---|---|
| `parse_cli_args(("https://search.brave.com/go/v1/TOKEN",))` | `CliArgs(("https://search.brave.com/go/v1/TOKEN",), 120)` |
| `parse_cli_args(("/go/v1/TOKEN",))` | normalized to `https://search.brave.com/go/v1/TOKEN`, timeout 120 |
| `parse_cli_args(("/go/v1#TOKEN",))` | normalized to `https://search.brave.com/go/v1#TOKEN`, timeout 120 |
| `normalize_cloak_url("https://evil.example/go/v1/TOKEN")` | `CliInputError` (host) |
| `normalize_cloak_url("http://search.brave.com/go/v1/TOKEN")` | `CliInputError` (scheme) |
| `normalize_cloak_url("https://search.brave.com/other/TOKEN")` | `CliInputError` (path) |
| `parse_cli_args(())` or four URLs | `CliInputError` (count) |
| `parse_cli_args(("/go/v1/TOKEN", "--timeout", "0"))` / `parse_cli_args(("/go/v1/TOKEN", "--timeout", "601"))` | `CliInputError` (range) |
| Browser `open` raises on launch | `BrowserUnavailableError`; `main` exits 3 |
| `NavEvent(page_id="p", frame_is_main=True, url="https://example.org/final")` | `select_external_url([...]) == "https://example.org/final"` |
| `NavEvent(..., url="https://search.brave.com/...")` or `about:blank` | `None` (ignored) |
| `select_external_url([NavEvent(frame_is_main=False, ...)])` (pure filter) | `None` (subframe is nonqualifying under Behaviour 4; ignored) |
| `wait_for_external_url` returns `None` after timeout (no post-open navigation) | `ObserveResult(status="timeout", observed_url=None, ...)` |
| `wait_for_external_url` raises `NavigationBlockedError` (close/crash/navigation failure/download) | `ObserveResult(status="blocked", observed_url=None, detail=...)` |
| Page crash / download / same-host end | `ObserveResult(status="blocked", observed_url=None, ...)` |
| Post-open `NavEvent` with same-host URL / `about:blank` / unsupported scheme | `ObserveResult(status="blocked", observed_url=None, detail=...)` |
| `NavEvent` recorded before the wait starts (initial cloak-page load) | ignored; no result derived from it |
| First qualifying external nav at `t`, second qualifying nav inside the 1.5 s window | adapter returns the second (last) event; `ObserveResult(status="observed", observed_url=<second>)` after the fixed 1.5 s settle |
| Qualifying nav followed by nonqualifying navs inside the 1.5 s window | candidate unchanged; `observed_url` remains the last qualifying event |
| Qualifying nav followed by no further events | adapter returns the candidate after the 1.5 s settle — **not** after the full configured timeout; `observed` |
| `timeout_s=1`, qualifying nav at `t=0.9 s` | settle capped at remaining `0.1 s`; last qualifying event returned by the deadline; no full-timeout wait |
| Deadline expires with no qualifying external nav and no post-open nav | `None` → `ObserveResult(status="timeout", observed_url=None, ...)` |
| First post-open nav nonqualifying and no qualifying candidate | adapter returns that `NavEvent` → `ObserveResult(status="blocked", observed_url=None, detail=...)` |
| Only a post-open subframe `NavEvent` (`frame_is_main=False`) and no qualifying candidate | adapter returns that subframe event (**not** `None`); `ObserveResult(status="blocked", observed_url=None, detail=<only subframe navigation observed>)` |
| Close/crash/navigation failure/download during the 1.5 s settle (before or after candidate) | `NavigationBlockedError` → `ObserveResult(status="blocked", observed_url=None, detail=...)` |
| Two links, first blocked, second observed | results in input order; `main` exits 1 |
| All links observed | one `observed:` line per link (input order); `main` exits 0 |
| Link times out / blocked | `<index>. timeout: <detail>` / `<index>. blocked: <detail>`; `main` exits 1 |
| Tests replace `create_browser_adapter` / `observe_urls` before `main` | `main` uses the replacements at call time; no real browser or Playwright import |
| Ctrl-C mid-run | only the completed one-line results printed (input order); `main` exits 130 |

## Errors
- `CliInputError` — invalid URL form, host, scheme, path, count, empty token, or timeout
  outside 1..600. No browser is launched.
- `BrowserUnavailableError` — Playwright import/launch or browser environment failure from
  `create_browser_adapter()`. No result is produced for that run; `main` exits 3.
- `NavigationBlockedError` — typed signal raised by
  `BrowserAdapter.wait_for_external_url(timeout_s)` for page close/crash, navigation
  failure, or download at any time during the wait, including inside the 1.5-second settle
  window and after a qualifying candidate. `observe_urls` catches it and turns it into a
  `blocked` status; it never escapes the per-link loop or `main`. A returned post-open
  `NavEvent` that is non-qualifying (same-host by exact host match, blank, or unsupported
  scheme) also becomes `blocked`, without raising.
- Per-link `timeout` and `blocked` are **statuses**, not exceptions; they are recorded in
  `ObserveResult.detail` and do not stop later links.
- No exception from token parsing/verification is reused by this CLI: it never parses or
  verifies tokens. See [`CONTRACT.md`](CONTRACT.md) for the offline decoder errors.

## Out of scope
- No independent decryption, token parse, or signature check by the CLI; no call to
  `extract_token`, `parse_token`, or the other old API from the observe path.
- No changes to the old API, [`CONTRACT.md`](CONTRACT.md), existing tests, or README.
- Changes to `pyproject.toml` for an optional Playwright extra and a console entry point
  are in scope.
- No bulk search and no more than 3 URLs per run.
- No network activity beyond the Chrome navigation to the supplied cloak URL and whatever
  the Brave page itself does when the human interacts with it.
- No headless mode, persistent context, CDP attach, retries, CAPTCHA bypass, or fallback
  path of any kind.
- No click automation, `evaluate`/injection, routing/interception, DOM or target extraction
  before the human confirms, and no direct call to `/api/urlkey`.
- No real Chrome, real Brave site, or real network in the new tests — fakes only.
- No configurable, extended, or repeated settle: the 1.5-second window is fixed, anchored to
  the first qualifying navigation, capped by the remaining configured timeout, never followed
  by a full-timeout wait, and never retried.

## Planner map
| Contract behaviour | Boundary exercised | Fake-control point |
|---|---|---|
| 1 input normalization/validation | `parse_cli_args`, `normalize_cloak_url` | pure strings; no browser |
| 2 visible fresh browser, lazy import | `create_browser_adapter`, `main` | replace `create_browser_adapter`; fake raises `BrowserUnavailableError` |
| 3 navigate only supplied URL | `BrowserAdapter.open` | fake records exact URL argument |
| 4 external nav filter (exact host), popups, same filter applied live | `select_external_url`, `wait_for_external_url` | canned `NavEvent` lists, including popup `page_id`s; assert exact-host exclusion and last-in-window selection |
| 5 `observed` labeling + one-line output | `observe_urls`, `main` stdout | canned `NavEvent` → `ObserveResult` → exact stdout line; no settle-timing line |
| 6 timeout, no retry, fixed 1.5 s settle capped by remaining timeout | `wait_for_external_url`, `observe_urls` | `None` return, single call assertion; fake emits first qualifying nav then later qualifying/nonqualifying navs; assert 1.5 s settle, last qualifying returned, no full-timeout wait, cap when remaining timeout < 1.5 s |
| 7 blocked conditions incl. during settle and after candidate | `wait_for_external_url`, `observe_urls` | fake raises `NavigationBlockedError` before/during/after settle; first nonqualifying post-open `NavEvent` → blocked; nonqualifying after candidate does not replace it; pre-wait events ignored |
| 8 order, continue, exit codes | `observe_urls`, `main` | mixed fake results |
| 9 cleanup and Ctrl-C | `BrowserAdapter.close_page`/`close`, `main` stdout | fake call log; injected `KeyboardInterrupt`; assert only completed lines, exit 130 |
| authoritative orchestration; replaceable seams | `observe_urls`, `create_browser_adapter`, `main` | replace module attributes before `main`; assert call-time lookup |

## Verification
- Run `python3 -m pytest tests/ -q`; all pre-existing decoder tests must stay green.
- New tests are added under `tests/` and use only fakes for `BrowserAdapter` and canned
  `NavEvent` sequences; they must not import Playwright or open a browser.
- Tests must exercise each row of the planner map, especially exit codes 0/1/2/3/130,
  cleanup in `finally`, and the absence of retry after timeout or block. They must also
  assert the exact one-line stdout templates, that `main` resolves `create_browser_adapter`
  and `observe_urls` at call time (module-attribute replacement), and that
  `NavigationBlockedError` is converted to `blocked` rather than escaping.
- Tests must assert the settle semantics: exactly one `wait_for_external_url` call per link;
  a fixed 1.5-second window anchored to the first qualifying external HTTP(S) main-frame
  navigation away from exact host `search.brave.com`; the **last** qualifying event observed
  inside that window is returned; later qualifying events inside the window replace the
  candidate while nonqualifying events do not; the window is capped at
  `min(1.5, timeout_s - elapsed)` and the overall wait never exceeds `timeout_s`; no
  full-timeout wait after a candidate and no retry.
- Tests must assert the None/blocked/timeout split: `None` only when the deadline expires
  with no post-open navigation (`timeout`); a first nonqualifying post-open navigation with
  no qualifying candidate (`blocked`); a typed close/crash/navigation-failure/download error
  at any point in the wait, including inside the settle window and after a candidate
  (`blocked`, `observed_url=None`).
- Tests must assert the subframe rule: a post-open `NavEvent` with `frame_is_main=False` is
  nonqualifying under Behaviour 4; with no qualifying candidate `wait_for_external_url`
  returns that subframe event (**not** `None`) and `observe_urls` records `blocked` with a
  `detail` indicating only subframe navigation was observed. Tests must assert `None`/`timeout`
  is returned **only** on deadline expiry with no post-open `NavEvent` in any frame.
- Tests must assert the exact settle latency note: an `observed` result is produced only
  after the fixed 1.5 s settle (or the shorter remaining timeout), with no additional
  waiting, no second wait call, and no extra stdout line.
- Test author works from this file without reading implementation; expected values come
  from this contract, not from the code under test.
