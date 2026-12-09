# Contract: transparent keep-alive HTTPS connection reuse for the default POST (http-pool)

Status: authoritative for Feature 2 — transparent HTTPS connection reuse in the
default POST path of `brave_url_decloak.decrypt`. The committed warm-bridge
contract in `tasks/api-speed/CONTRACT.md` remains authoritative for the single-call
API and is not changed here. Tests are authored from this file only; test authors
must not read `src/`. This document is frozen before any implementation or test
exists; the interface, semantics, errors, seams and examples below are the
specification from which both are derived.

## Promise
Every default `decrypt_token` / `decrypt_url` POST reuses a bounded set of
keep-alive HTTPS connections under one per-call deadline, with unchanged single-call
semantics, unchanged CLI behaviour, no new dependency, no public API change and no
change to the verbatim one-shot `default_http_post`.

## Lineage and numbering (binding)
Behaviours 13–24 were frozen in `tasks/api-batch/CONTRACT.md` and deferred from
Feature 1. This document makes them the in-scope authority for Feature 2 and
records the resolved design decisions that were left open there. Behaviour 25 is
new here.

Numbering is deliberately preserved: the behaviours below are numbered **13**
through **25**, exactly as 13–24 appear in `tasks/api-batch/CONTRACT.md`, with the
`BaseException` behaviour added as **25**. They are NOT renumbered to 1–12. All
cross-references from `tasks/api-batch/CONTRACT.md` to behaviours 13–24 stay valid
and refer to the expanded, authoritative statements in this document.

## Interface

### New module `src/brave_url_decloak/decrypt/_http_pool.py` (binding)
All names are private. The module is imported ONLY from `_api._default_http_post`
on the default branch, at call time. No package-level import references it.

```python
_MAX_CONNECTIONS: int = 8
_IDLE_TTL: float = 30.0

getpid = os.getpid          # () -> int
clock = time.monotonic      # () -> float

def _register_at_fork(*, after_in_child=None) -> None: ...
def _new_connection(host: str, port: int, timeout: float) -> http.client.HTTPSConnection: ...
def _endpoint(url: str) -> tuple[str, str, int, str]: ...
def _ensure_owner_pid() -> None: ...
def _after_in_child() -> None: ...
def shutdown() -> None: ...
def _checkout(key: tuple[str, str, int], deadline: float) -> tuple[object | None, bool]: ...
def _checkin(key: tuple[str, str, int], conn: object, now: float) -> None: ...
def _discard(conn: object) -> None: ...
def _remaining(deadline: float) -> float: ...
def _apply_timeout(conn: object, deadline: float) -> float: ...
def _has_close_header(response: object) -> bool: ...
def post(url: str, payload: dict, timeout: float) -> dict: ...
```

Module state is created at `_http_pool` import (never at package import):
`_pool_lock: threading.Lock`,
`_pool: dict[tuple[str, str, int], list[_Entry]]`,
`_owner_pid: int = getpid()`, plus registration of `_after_in_child` through
`_register_at_fork` when available and `atexit.register(shutdown)`. NO socket,
connection or thread is created at import. `_pool_lock` is held only for dict
pop/insert/expiry bookkeeping and is NEVER held while `request`, `getresponse` or
`read` runs. `_Entry` holds `conn` and `last_used: float`. `_endpoint` returns
`(scheme, host, port, path)`; for `URLKEY_ENDPOINT` today that is
`("https", "search.brave.com", 443, "/api/urlkey")`.

### `_api.py` additions (the ONLY edits permitted in that file)
Placed immediately after the unchanged `default_http_post`:

```python
_ORIGINAL_DEFAULT_HTTP_POST = default_http_post   # identity anchor for the override check

def _default_http_post(url: str, payload: dict, timeout: float) -> dict:
    current = default_http_post                   # module-global lookup at CALL time
    if current is not _ORIGINAL_DEFAULT_HTTP_POST:
        return current(url, payload, timeout)     # name-level override wins; no pool import
    from . import _http_pool                      # lazy import; only on the real default path
    return _http_pool.post(url, payload, timeout)
```

And the single selection change in `decrypt_token`:
`post = http_post or default_http_post` becomes
`post = http_post or _default_http_post`.

`decrypt_url` needs NO edit because it delegates to `decrypt_token`. Everything
else in `_api.py` — signatures, validation, payload construction, call sites, and
the verbatim `default_http_post` body — is untouched; its `Request` carries only
`Content-Type: application/json`, and the `Connection: close` seen on the wire is
added unconditionally by `urllib.request.AbstractHTTPHandler.do_open`, not set by
the function. There is no new public export in `decrypt/__init__.py`; no
`pyproject.toml` change; the dependency baseline stays `cryptography>=41`;
stdlib only (`http.client`, `ssl`, `json`, `os`, `threading`, `time`, `atexit`,
`urllib.parse`).

## Deadline semantics

`_http_pool.post` computes exactly ONE `deadline = clock() + timeout` at entry.
Every phase recomputes `remaining` against that same deadline; no phase starts a
fresh timeout window.

| phase | computation and required action |
|---|---|
| Entry | `deadline = clock() + timeout`, once, before any pool or connection work. |
| Connection establishment | `_new_connection(host, port, remaining)` with `remaining = max(0.0, deadline - clock())`; if `remaining <= 0`, raise the timeout error before constructing the connection. |
| Acquiring a pooled connection | `_pool_lock.acquire(timeout=remaining)` with `remaining` recomputed immediately before the wait; a missed wait raises the timeout error and never blocks past the deadline. |
| Request write | Recompute `remaining`; `_apply_timeout` sets `conn.timeout` (and `conn.sock.settimeout` when a socket is exposed) to `remaining`; if zero, raise without writing. Then `conn.request("POST", "/api/urlkey", body=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})`. |
| Response read | Recompute `remaining` before `getresponse()` and again before `read()`; apply the same way; if zero, raise. `HTTPResponse.read()` takes no timeout argument, so the deadline is enforced by the socket timeout plus these pre-read checks. |
| Stale re-send | Uses the SAME `deadline`; no second `clock() + timeout`; if no budget remains, raise instead of re-sending. |
| Check-in | `_checkin` creates no new deadline; it stamps `last_used = clock()` solely for the `_IDLE_TTL` age calculation. |

## Behaviours 13–25 (binding; each independently testable and falsifiable)

13. **Default selector and laziness.** The default branch routes through
    `_api._default_http_post`; with `http_post=` supplied that object is called
    verbatim as `(url, payload, timeout)` and `_http_pool` is neither imported nor
    consulted. `_default_http_post` imports `_http_pool` only inside its own body,
    after the identity check. No pool state exists on the injected path.

14. **Stdlib only.** No third-party import exists in `_http_pool`; connections are
    created exclusively via `http.client.HTTPSConnection`. `pyproject.toml`
    dependencies remain exactly `cryptography>=41`. Permitted stdlib modules are
    `http.client`, `ssl`, `json`, `os`, `threading`, `time`, `atexit`,
    `urllib.parse`.

15. **Keyed pool, exclusive checkout, no lock during I/O.** Entries are keyed by
    `(scheme, host, port)` — today `("https", "search.brave.com", 443)`. A
    checked-out connection belongs to exactly one thread until it is checked in.
    `_pool_lock` is never held while `request`, `getresponse` or `read` runs, so
    POSTs across threads still overlap. `_pool_lock` is held ONLY for dict
    bookkeeping: expired and surplus entries are POPPED under the lock and
    `_discard()` is called AFTER the lock is released, so a `close()` implementation
    that re-enters pool code cannot deadlock.

16. **Keep-alive semantics and check-in conditions.** A default POST sends headers
    exactly `{"Content-Type": "application/json"}` with NO `Connection` header key
    at all, reads the full response body, and returns the connection to the pool
    ONLY IF all four hold: (a) it is still owned by the calling PID; (b)
    `response.will_close is False`; (c) `response.getheader("Connection")` does
    not contain a `close` token; (d) `len(entries) < _MAX_CONNECTIONS`. Otherwise
    the connection is discarded. Every connection that is NOT checked in must be
    DISCARDED — `close()` called on it — on every error path, including a fresh
    connection that fails in `request()` or `getresponse()`, a pooled connection
    whose `read()` fails, and the STALE socket that triggered the single re-send
    (closed before the re-send proceeds). A discarded connection is never returned
    to the pool, and no error message contains traceback text. Two overrides apply
    and are unchanged: behaviour 20 forbids `close()` on an inherited connection,
    and behaviour 25 WINS on a `KeyboardInterrupt` / `SystemExit` / `GeneratorExit`
    path — there is NO check-in AND NO `close()`. HTTP status is deliberately NOT
    one of the four conditions: ANY status in 200-299 is accepted and its JSON body
    parsed; any status outside 200-299 raises
    `DerivationServiceError(f"HTTP {response.status} from /api/urlkey")`, and a 3xx
    is non-2xx because the pooled path does NOT follow redirects. A fully drained
    non-2xx body may still be followed by a retained connection while the error is
    raised normally.

17. **Fresh connection on miss / full pool / idle expiry.** On checkout an entry
    whose `clock() - last_used > _IDLE_TTL` is discarded and a fresh connection is
    created. No timer or reaper thread exists. A pool miss and a full pool also
    create fresh connections.

18. **Cap behaviour.** `_MAX_CONNECTIONS = 8` bounds RETAINED IDLE connections, so
    it only takes effect when more than `_MAX_CONNECTIONS` connections are checked
    out concurrently; with sequential reusable POSTs the pool holds a single
    entry and the cap is never reached. At the cap a surplus owned connection is
    closed and not retained; an expired connection is closed on checkout. Both
    `_MAX_CONNECTIONS` and `_IDLE_TTL` are module attributes patchable by tests.

19. **Stale-socket re-send, exactly.** At most ONE re-send per POST, and only when
    BOTH conditions hold: (a) the connection came from the pool — a reused
    connection, never a freshly created one; and (b) no response bytes were
    received — a failure in connect/write/`getresponse()` such that
    `getresponse()` never returned. A raise FROM `getresponse()` counts as "no
    response bytes received"; only a successful `getresponse()` sets the
    bytes-seen flag. There is no re-send once `getresponse()` has returned, nor for
    a fresh-connection failure, an HTTP error status (any status outside 200-299,
    including a 3xx — the pooled path does NOT follow redirects), invalid or
    non-object JSON, or an exhausted deadline. The re-send uses a FRESH connection
    and a BYTE-IDENTICAL body under the original single deadline. If no budget
    remains, raise instead of re-sending. The STALE socket that triggered the
    re-send is DISCARDED — `close()` called — before the re-send proceeds
    (behaviour 16). This is transport-level stale-socket recovery, not a semantic
    retry, and no other retry exists.

20. **Thread safety and fork safety.** Checkout and check-in are thread-safe. The
    pool records `_owner_pid`; on a PID change it drops inherited entries WITHOUT
    `close`, `shutdown`, `terminate`, `kill` or `wait`, replaces `_pool_lock`, and
    creates fresh connections lazily. A connection whose creating PID differs from
    the calling process's PID is DROPPED WITHOUT `close()`, `shutdown`,
    `terminate`, `kill` or `wait` — including when the PID changes between checkout
    and check-in while a POST is in flight, and including from `shutdown()` and
    the `atexit` handler. `shutdown()` and the `atexit` handler are PID-aware and
    close ONLY connections owned by the calling process; only such connections may
    ever be closed. An `after_in_child` hook is registered where available.

21. **Error mapping and messages.** Identical to `default_http_post`: HTTP status
    outside 200-299 (ANY status in 200-299 is accepted and its JSON body parsed; a
    3xx is non-2xx and raises — the pooled path does NOT follow redirects) →
    `DerivationServiceError("HTTP <code> from /api/urlkey")`; transport failure
    → `DerivationServiceError("network failure calling /api/urlkey: ...")`; bad
    JSON → `"/api/urlkey returned invalid JSON"`; non-object JSON →
    `"/api/urlkey returned a non-object response"`. No new error class, no
    traceback text. Every new message keeps its recognizable leading marker and is
    bounded to 300 characters TOTAL. Feature 2 adds NO `NodeBridgeError` path, so
    all pre-existing `NodeBridgeError` messages keep their markers and their
    <=300 bound.

22. **Both override routes bypass the pool.** `http_post=` injection wins exactly
    as before. Separately, when `_api.default_http_post` is no longer the original
    object, the selector calls that replacement with `(url, payload, timeout)` and
    never imports or consults `_http_pool`. The identity anchor
    `_ORIGINAL_DEFAULT_HTTP_POST` is captured once at `_api` module load.

23. **CLI unaffected.** No change to `cli.py` or `_cli_runtime.py`; output lines,
    input order, flags and exit codes are unchanged. Existing CLI tests that patch
    `default_http_post` pass through behaviour 22.

24. **Verbatim one-shot function and Feature 1 unaffected.** `default_http_post`
    keeps its `urllib.request.urlopen` body unchanged; its `Request` carries only
    `Content-Type: application/json`, and the `Connection: close` it sends on the
    wire is added unconditionally by `urllib.request.AbstractHTTPHandler.do_open`
    (which also closes the socket after the single request), not set by the
    function itself. A test may therefore assert the absence of a `Connection` key
    on the `Request` object, and may assert that no keep-alive is possible through
    this path, but must not assert that the function sets the header. Direct
    callers and `urlopen`-patched tests are untouched. `decrypt_tokens`,
    `decrypt_urls`, `DecryptOutcome` and `_api_batch._make_pool` gain nothing and
    lose nothing.

25. **`BaseException` propagation.** No pool path catches `BaseException`;
    `KeyboardInterrupt`, `SystemExit` and `GeneratorExit` always propagate out of
    `post`, `_checkout`, `shutdown` and the re-send loop. No outcome or error
    message ever contains traceback text. No check-in occurs on those paths.

## Errors

| Failure path | Exception | Exact message |
|---|---|---|
| Non-2xx response | `DerivationServiceError` | `f"HTTP {response.status} from /api/urlkey"` |
| Transport failure (`OSError`, `http.client.HTTPException`, SSL/socket errors, connect/write/getresponse/read failure) | `DerivationServiceError` | `("network failure calling /api/urlkey: " + str(exc))[:300]` |
| Deadline exhausted at checkout lock, before connect/write, or before getresponse/read; re-send skipped for lack of budget | `DerivationServiceError` | `"network failure calling /api/urlkey: request timed out"` |
| Invalid JSON body | `DerivationServiceError` | `"/api/urlkey returned invalid JSON"` |
| JSON body not an object | `DerivationServiceError` | `"/api/urlkey returned a non-object response"` |
| `close()` failure during discard | swallowed | `except Exception: pass`; no message |
| `KeyboardInterrupt` / `SystemExit` / `GeneratorExit` | propagated unchanged | — |

Status rule (binding): ANY status in 200-299 is accepted and its JSON body parsed;
any status outside 200-299 raises
`DerivationServiceError(f"HTTP {response.status} from /api/urlkey")`. The pooled
path does NOT follow redirects: a 3xx is a non-2xx status and raises.

Resource-safety rule (binding): every connection NOT checked in is DISCARDED
(`close()` called) on every error path per behaviour 16 — including a fresh
connection failing in `request()` / `getresponse()`, a pooled connection whose
`read()` fails, and the STALE socket before the single re-send. A discarded
connection is never returned to the pool, and no message contains traceback text.
Behaviour 25 WINS: on `KeyboardInterrupt` / `SystemExit` / `GeneratorExit` there
is NO check-in AND NO `close()`; behaviour 20 forbids `close()` on an inherited
connection.

Every new message keeps its recognizable leading marker and is bounded to 300
characters TOTAL; no traceback text is ever included. The pre-existing
`NodeBridgeError` leading markers are preserved unchanged:
`could not run Node POPRF bridge:`, `POPRF bridge request timed out`,
`POPRF bridge lock wait timed out`, `POPRF bridge is closed`,
`POPRF bridge returned a non-object response`,
`POPRF bridge reported failure:`.

## Allowed test observation seams (binding; exhaustive)

Feature 2 (new):
- `_api._default_http_post(url, payload, timeout)` — new internal selector for the
  default branch; patch to replace the pooled path wholesale.
- `_api.default_http_post` — verbatim one-shot and name-level override,
  identity-checked against the module-load capture `_ORIGINAL_DEFAULT_HTTP_POST`.
- `_http_pool.post`, `_http_pool._new_connection`, `_http_pool.getpid`,
  `_http_pool.clock`, `_http_pool.shutdown`, `_http_pool._MAX_CONNECTIONS`,
  `_http_pool._IDLE_TTL`, `_http_pool._after_in_child`, `_http_pool._checkout`,
  `_http_pool._checkin`, `_http_pool._discard`, `_http_pool._pool` (inspection
  only).
- `decrypt_cli._is_bare_token` — established pre-existing CLI seam used by four
  existing test files (`tests/test_decrypt.py`, `tests/test_cli_speed.py`,
  `tests/test_api_speed.py`, `tests/test_http_pool.py`).
- `os.register_at_fork` + `importlib.reload` as the hook-capture route; a test
  using it must save and restore the reloaded module's `_register_at_fork`.
- `atexit.register` — inspectable; no unregister required.
- `sys.modules["brave_url_decloak.decrypt._http_pool"]` — for the negative-import
  assertion on the injected path.

Fake connection returned by `_new_connection`: `request(method, path, body,
headers)` is called as `conn.request("POST", "/api/urlkey",
body=json.dumps(payload).encode("utf-8"), headers={"Content-Type":
"application/json"})` — fakes must accept keyword names `body` and `headers`, and
tests assert no `Connection` header key is present. `getresponse()` is called once
per attempt. `close()` is called only on discard/shutdown of a PROCESS-OWNED
connection, never on an inherited one: a connection whose creating PID differs
from the calling process's PID is dropped without `close()`, `shutdown`,
`terminate`, `kill` or `wait`, including when the PID changes between checkout and
check-in mid-POST. The optional inspectable `timeout`
attribute is assigned by `_apply_timeout`, and `sock.settimeout(remaining)` is
called when `sock` exists. `_new_connection` receives `(host, port, timeout)` =
`("search.brave.com", 443, remaining_budget)`.

Fake response: `status: int`; `read() -> bytes` called once and fully;
`will_close: bool`; `getheader(name) -> str | None` called with `"Connection"`,
returning `None` when unimplemented.

Fake payload shape from `decrypt_token`:
`{"sid": token[:40], "blinded_element": blinded_messages[0]}`; body bytes must be
byte-identical across a re-send.

Feature 1 seams remain binding and unchanged: the public `decrypt_tokens` /
`decrypt_urls` / `DecryptOutcome` names and signatures;
`_api.SIGNATURE_PUBLIC_KEY_B64`; `_api.decrypt_token` / `_api.decrypt_url`
call-time lookup; `_api_batch._make_pool`; `_api.default_bridge`,
`_api.default_http_post`, `_api._default_bridge_call`;
`_api_runtime.get_default_bridge`, `_new_process`, `getpid`, `clock`,
`_register_at_fork`, `shutdown` and the returned bridge's `__call__(payload, *,
timeout)`, `close()`, `reset_after_fork()`; `_cli_runtime._new_process`,
`_make_pool`, `PersistentBridge`, `CliRuntime`; the `subprocess.Popen` autouse
safety fence; `urllib.request.urlopen` for direct calls to the verbatim
`default_http_post`.

Only permitted pre-existing test edit: the `expected_public` set in
`tests/test_api_speed.py` (already applied in Feature 1). All other existing
tests, including CLI tests that patch `default_http_post`, must pass unchanged.

## Examples (input → expected-observable-outcome)

| input / situation | expected observable outcome |
|---|---|
| Two sequential default `decrypt_token` calls, fake conn stays open, `will_close=False` | 1 `_new_connection` call, 2 `request(...)` calls with no `Connection` header, one check-in after each, two correct URLs |
| Three POSTs with fake `will_close=True` | 3 connections created, each closed after the body read, pool empty |
| Nine concurrent reusable POSTs, cap 8 | 9 connections created, 8 retained entries, 1 connection closed at the cap; a subsequent POST reuses one of the retained connections |
| `_IDLE_TTL` patched to 0, two POSTs separated by advancing `clock` | first conn discarded on the second checkout (one `close()`), second connection created, no reaper thread |
| Reused conn raises `RemoteDisconnected` in `request` with no response | exactly one re-send: fresh `_new_connection`, byte-identical body, one `deadline = clock() + timeout`, then success |
| Reused conn raises AFTER `getresponse()` returned `status=200` | zero re-sends; `DerivationServiceError("network failure calling /api/urlkey: ...")` <= 300 chars |
| Fresh conn raises before response | zero re-sends; `DerivationServiceError` with the network-failure prefix |
| Fake response `status=503` | `DerivationServiceError("HTTP 503 from /api/urlkey")`, zero re-sends, no traceback text |
| Fake body `b"[1,2]"` / `b"nope"` | `"/api/urlkey returned a non-object response"` / `"/api/urlkey returned invalid JSON"`; zero re-sends |
| `_http_pool.getpid` changed between two POSTs | inherited fake records zero `close`/`terminate`/`kill`/`wait`; the child creates its own connection lazily; child `shutdown()` leaves the inherited conn untouched |
| `http_post=` supplied on a single call and on a default batch call | injected callable receives the original `timeout` as its third arg; `_http_pool` absent from `sys.modules`; zero connections |
| `_api.default_http_post` monkeypatched to a spy | spy called once per default POST with `(url, payload, timeout)`; zero `_new_connection` calls; the CLI test seam is preserved |
| `timeout=7` with a stepping fake `clock` | `_new_connection` timeout is the remaining budget at creation; lock wait, write, `getresponse` and `read` each recompute remaining under the same `clock()+7`; an exhausted budget raises before any re-send |
| Fake raises `KeyboardInterrupt` / `SystemExit` / `GeneratorExit` | propagates out of `decrypt_token`, the batch and the CLI; no outcome returned, no check-in, no message wrapping |
| Eight concurrent default POSTs behind a barrier | eight distinct connections, no two threads on one connection, no lock held during I/O, results in input order |
| Five-token `decrypt_tokens` with the default POST | same five outcomes and the same bridge call counts as Feature 1; the pool adds no batching, caching or pipelining |

## Resolved design decisions

1. **Lazy connection creation on first default POST; no warm-up thread.**
   Rationale: the first token still pays ~123 ms setup, but eager warm-up would
   violate no-import-side-effects and fork safety and would waste sockets when
   callers inject `http_post`. Trade-off: first-call latency is unchanged from
   the one-shot path.

2. **`_MAX_CONNECTIONS = 8` and `_IDLE_TTL = 30.0`.** Rationale: 8 matches
   `_api_batch._DEFAULT_MAX_WORKERS = 8` and `_cli_runtime._MAX_WORKERS = 8`, so an
   eight-worker batch can check out eight connections at once and retain them,
   bounding Brave-side fd usage; the cap constrains concurrency, not sequential
   reuse. 30 s is long enough to amortise the measured ~123 ms connect cost across
   a burst and short enough that an early Brave-side idle close is covered by the
   one-shot stale re-send; there is no background reaper. Trade-off: retained
   sockets persist for up to 30 s after the last use.

3. **`atexit.register(shutdown)` at lazy module import, mirroring `_api_runtime`.**
   Rationale: deterministic cleanup of process-owned sockets at interpreter exit;
   the PID check prevents touching inherited sockets. Trade-off: interpreter-exit
   close may be noisy if the server already closed the connection.

4. **Exactly ONE transport-level stale re-send.** Rationale: covers a Brave-side
   idle close of a pooled socket without introducing a semantic retry layer.
   Trade-off: if Brave processed the first POST but the reply was lost, the
   re-send duplicates server work (~254 ms) and one request; there is no semantic
   side effect.

5. **Shared pool with exclusive checkout; no thread locals.** Rationale: a
   per-thread pool would multiply connections beyond the cap and break the
   eight-way reuse promise. Trade-off: tiny lock bookkeeping on checkout/check-in.

6. **HTTP status is NOT a check-in condition.** Rationale: behaviour 16's four
   conditions are followed literally; draining the body is what makes a socket
   reusable. Trade-off: a fully drained non-2xx body may be followed by a retained
   connection while the error is raised normally.

7. **`_new_connection` receives the REMAINING budget
   `max(0.0, deadline - clock())`.** Rationale: a single deadline bounds the whole
   operation including connect, so the re-send cannot exceed the original
   `timeout`. Trade-off: a frozen fake clock still observes the caller's `timeout`
   rather than zero.

8. **A raise from `getresponse()` counts as "no response bytes received".**
   Rationale: only a successful `getresponse()` proves bytes arrived; a raise
   inside it is indistinguishable from a lost reply on a stale socket. Trade-off:
   one re-send is allowed for a pooled connection whose `getresponse()` raised.

9. **`Connection: close` detection is a case-insensitive token match against
   comma-separated values from `getheader("Connection")`.** Rationale: HTTP
   permits token lists and casing variation; absent or `None` means reusable. The
   library itself sends NO `Connection` header at all. Trade-off: a nonstandard
   header value is treated as reusable unless it contains the `close` token.

10. **Exactly one module-level `threading.Lock` inside `_http_pool`, created only
    on lazy import, never held during I/O, replaced in the child hook — the
    `_api_runtime` model.** Rationale: one lock is sufficient for dict
    bookkeeping, and replacing it after fork avoids inherited-lock deadlock.
    Trade-off: package import creates no lock, socket, connection or thread, so
    pool setup is deferred to first use.

## Out of scope
- Cross-token batching (`blindBatch` / `finalizeBatch`): `info` derives from the
  per-token `sid = token[:40]` and one `info` per batch is cryptographically
  wrong. Never propose or implement it.
- Result caching, deduplication, reuse of bridge states or blinded elements,
  request-ID pipelining, or more than two bridge ops and one POST per token.
- New dependencies of any kind, HTTP/2, any `pyproject.toml` change.
- Any CLI change: source, output, flags, exit codes, worker lifecycle.
- Any change to `poprf_bridge.mjs`, the vendored WASM, or `_assets/`.
- Changing `decrypt_token` / `decrypt_url` signatures, validation, payloads or
  typed-error semantics, or the verbatim `default_http_post`.
- Changing the Feature 1 batch API surface or behaviour.
- Changing the user's SearXNG patch or other downstream integration code.
- Semantic retries, retry budgets, backoff, rate limiting, or re-sends other than
  the exact stale-socket case in behaviour 19.
- Pooled behaviour on the injected `http_post` path; changes to
  `tasks/api-batch/CONTRACT.md`.
- External network calls in tests or verification; fakes only.
- Any new public export.

## Verification
- Freeze tests from this contract before implementation; the implementer may not
  edit `tests/`. Authors must not read `src/`.
- Generate signed tokens locally with the pattern in `tests/helpers.py`; inject
  `_api_runtime._new_process` and `_http_pool._new_connection` fakes; patch
  `_api._default_http_post` or `default_http_post` as required. Patch `clock` in
  `_api_runtime` and `_http_pool` for deterministic deadline assertions. Patch
  `getpid` in both runtime modules for fork simulations, and patch
  `subprocess.Popen` as an autouse safety fence (no real Node spawn).
- Assert the full stale-rule matrix (behaviour 19), the check-in conditions
  (behaviour 16), the cap and TTL (behaviours 17–18), both override routes
  (behaviours 13 and 22), the single deadline table, the errors table including
  the 300-character bound, `BaseException` propagation (behaviour 25), thread
  exclusivity with an eight-way barrier, and fork teardown silence.
- Run `python3 -m pytest tests/ -q`. "Done" means the FULL existing suite is
  green with only the `expected_public` set in `tests/test_api_speed.py` updated;
  no test performs network I/O (fakes only); no real Node process is spawned; and
  the public API, CLI output and Feature 1 behaviour are unchanged.
- Apply the lazy-TDD mechanical gate (red-for-the-right-reason, diff-scoped
  mutation score >= 60%, raise toward 80% for the re-send branch) and an
  independent critic pass that never sees the implementation.
