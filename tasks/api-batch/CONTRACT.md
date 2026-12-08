# Contract: Parallel batch decrypt API and pooled default HTTP POST (api-batch)

Status: authoritative for the new batch surface (Feature 1) and for transparent
HTTPS connection reuse in the default POST path (Feature 2). The committed warm
bridge contract in `tasks/api-speed/CONTRACT.md` remains authoritative for the
single-call API and is not changed here. Tests are authored from this file only;
test authors must not read `src/`.

## Promise
A SearXNG-style caller can decrypt many cloak tokens/URLs in one bounded parallel
call with deterministic input-ordered per-item outcomes, and every default POST
transparently reuses HTTPS connections — with unchanged single-call semantics, no
new dependency, and no CLI change.

## Interface

### New public surface (binding)
Exported from `brave_url_decloak.decrypt`:

```python
from collections.abc import Sequence
from dataclasses import dataclass

@dataclass(frozen=True)
class DecryptOutcome:
    ok: bool
    value: str | None = None
    error: DecryptError | None = None

def decrypt_tokens(
    tokens: Sequence[str],
    *,
    http_post: HttpPost | None = None,
    bridge: Bridge | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int | None = None,
) -> list[DecryptOutcome]: ...

def decrypt_urls(
    urls: Sequence[str],
    *,
    http_post: HttpPost | None = None,
    bridge: Bridge | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int | None = None,
) -> list[DecryptOutcome]: ...
```

`max_workers=None` means the documented default of **8**. An explicit integer
`>= 1` overrides it; effective workers are `min(len(items), limit)` (0 items →
no pool). `HttpPost`, `Bridge`, `DEFAULT_TIMEOUT` and `DecryptError` are the
existing names from `_api`.

### Unchanged public surface (binding)
- `decrypt_token(token: str, *, http_post=None, bridge=None, timeout=30.0) -> str`
  and `decrypt_url(url: str, **kwargs) -> str`: signatures, keyword-only
  parameters, defaults, validation, payload strings, call counts and typed errors
  are byte-for-byte unchanged.
- Exceptions `DecryptError`, `InvalidCloakDataError`, `NodeBridgeError`,
  `PoprfRejectedError`, `DerivationServiceError`; constants `URLKEY_ENDPOINT`,
  `DEFAULT_TIMEOUT`.
- `default_bridge(payload, *, timeout=...)` and `default_http_post(url, payload,
  timeout)` stay available with identical signatures, behaviour and messages.
  `default_http_post` keeps its urllib implementation and its `Connection: close`
  header.

### Allowed test observation seams (binding; exhaustive)
Tests may monkeypatch or inspect exactly these boundaries. All are call-time
lookups; none is bound at import time by the code under test unless stated.

Feature 1:
- `brave_url_decloak.decrypt.decrypt_tokens`, `decrypt_urls`, `DecryptOutcome`
  (public names and `inspect.signature`).
- `_api.SIGNATURE_PUBLIC_KEY_B64` — locally signed fixture tokens cannot validate
  without patching the verification public key.
- `_api.decrypt_token` and `_api.decrypt_url` — resolved from the module at call
  time; patch to a spy/fake to observe one call per item and the forwarded kwargs.
- `_api_batch._make_pool(max_workers)` — returns an `Executor`; patch to record
  the requested worker count or inject a fake executor.
- All existing seams: `_api.default_bridge`, `_api.default_http_post`,
  `_api._default_bridge_call`; `_api_runtime.get_default_bridge`, `_new_process`,
  `getpid`, `clock`, `_register_at_fork`, `shutdown`; the returned bridge object's
  `__call__(payload, *, timeout)`, `close()`, `reset_after_fork()`; and
  `_cli_runtime._new_process`, `_cli_runtime._make_pool`,
  `_cli_runtime.PersistentBridge`, `_cli_runtime.CliRuntime`.
- `subprocess.Popen` — autouse-patched as a safety fence (no real Node spawn),
  not a behavioural observation.
- `sys.modules` (the `_http_pool` entry) — deleted/inspected to observe Behaviour
  9's "never imports or consults `_http_pool`" requirement; a negative-import
  observation.

Feature 2:
- `_api._default_http_post(url, payload, timeout)` — new internal selector for
  the default branch; patch to replace the pooled path wholesale.
- `_api.default_http_post` — verbatim one-shot function; name-level override wins
  over the pooled path (see Behaviour 22).
- `_http_pool.post(url, payload, timeout)`, `_http_pool._new_connection(host,
  port, timeout)`, `_http_pool.getpid`, `_http_pool.clock`,
  `_http_pool.shutdown()`, `_http_pool._MAX_CONNECTIONS`, `_http_pool._IDLE_TTL`.
- Fake connection interface (a fake returned by `_new_connection`): `request(
  method, path, body, headers)`, `getresponse()`, `close()`. Fake response:
  `status: int`, `read() -> bytes`, `will_close: bool`, `getheader(name) ->
  str | None` (return `None` when unimplemented). The library calls `request`
  with `method="POST"`, `path="/api/urlkey"`, `body=json.dumps(payload).encode(
  "utf-8")`, and headers containing `Content-Type: application/json` and **no**
  `Connection: close`; the endpoint host/port are `search.brave.com` / `443`.
- `urllib.request.urlopen` — remains the seam used by direct calls to the
  verbatim `default_http_post`.
- `os.register_at_fork` + `importlib.reload` as the hook-capture route; a test
  using it must save and restore the reloaded module's `_register_at_fork`.

### Test baseline note (binding)
The only permitted edit to a pre-existing test is the exact-export assertion in
`tests/test_api_speed.py` (the `expected_public` set), which must add the three
new public names. Every other pre-existing test, including the CLI tests that
monkeypatch `default_http_post`, must pass unchanged.

### Decisions confirmed by the user
The user confirmed all three planner defaults, so they are binding:
- Batch function names and signature: `decrypt_tokens` and `decrypt_urls`, each
  with keyword-only `http_post`, `bridge`, `timeout`, `max_workers`.
- Result shape: frozen `DecryptOutcome(ok, value, error)`.
- Default concurrency cap: `max_workers=None` means **8**.

No decision remains open.

## Behaviours

### Feature 1 — parallel batch API

1. `decrypt_tokens` calls the module attribute `_api.decrypt_token` exactly once
   per input token; `decrypt_urls` calls `_api.decrypt_url` exactly once per input
   URL. Each call receives only the forwarded `http_post`, `bridge` and `timeout`
   values, verbatim.
2. For `n` items there are exactly `n` `blind` ops, `n` `finalize` ops and `n`
   POSTs. No cross-token batch op, no result or state caching, and no pipelining
   on the bridge pipe is ever used.
3. A fresh executor is created per call through `_api_batch._make_pool` with
   `min(n, 8)` workers by default. No executor is stored at module scope. Two
   concurrent batch calls from different threads each own their executor and may
   share only the process-wide bridge singleton and the HTTP connection pool.
4. Results are in input order regardless of completion order; outcome `i` always
   belongs to item `i`. Empty input returns `[]` with zero executor creations,
   zero Node spawns and zero POSTs.
5. A per-item failure never aborts the batch: it becomes
   `DecryptOutcome(ok=False, value=None, error=<typed error>)`. Success is
   `DecryptOutcome(ok=True, value=<str>, error=None)`. No `None` entries, no
   traceback text in the error message, no partial-result truncation.
6. A `DecryptError` subclass raised by an item is captured **by identity**. Any
   other `Exception` is wrapped as `DecryptError("unexpected batch failure:
   ...")`, message bounded to 300 characters. `KeyboardInterrupt`, `SystemExit`
   and `GeneratorExit` are not caught: they propagate, the per-call executor is
   still shut down via its context manager, and no outcome list is returned.
7. The default bridge's existing lock is unchanged: at most one bridge request is
   in flight on the pipe at any time, and it is released before the POST. The
   batch adds no new lock around bridge I/O or POSTs, so different items' POSTs
   overlap.
8. No singleton, executor or connection is captured at import time. A PID change
   (fork simulation via `_api_runtime.getpid` and `_http_pool.getpid`) makes the
   child drop inherited worker and pooled connections without `close`,
   `terminate`, `kill` or `wait` signals, and start its own lazily.
9. Injection wins entirely: `bridge=` supplied ⇒ no default Node worker is
   created; `http_post=` supplied ⇒ the HTTP pool is neither imported nor
   consulted. Both are forwarded to every item. If an injected callable is
   shared across workers, it must be reentrant; that is the caller's
   responsibility and is documented.
10. `timeout` keeps single-call meaning: each bridge operation gets one
    `clock() + timeout` deadline covering lock wait + write + read, and each
    `http_post` receives the original `timeout` as its third positional argument.
    There is **no separate batch deadline** and no cancellation. Conservative
    total bound: `ceil(n / w) * 3 * timeout` plus scheduling overhead, where
    `w = min(n, limit)`, because one item has at most a `blind` budget, a POST
    budget and a `finalize` budget.
11. `max_workers` is validated before any item is processed: a non-integer or a
    value `< 1` raises `ValueError` with no spawn, no executor and no POST.
    Effective concurrency is capped by `min(n, limit)`; the documented default
    of 8 matches the CLI's `_MAX_WORKERS` and keeps Brave load bounded while
    delivering the measured ~4x improvement for five tokens.
12. `inspect.signature` of `decrypt_token` and `decrypt_url` is unchanged; the new
    functions' signatures are exactly those in Interface.

### Feature 2 — pooled default HTTP POST

13. The default branch selects `_api._default_http_post`; the injected branch
    still selects `http_post` exactly as before. `_default_http_post` and
    `_http_pool` are imported lazily on first default use.
14. `_http_pool` uses only `http.client.HTTPSConnection` from the standard
    library. No dependency is added; `pyproject.toml` dependencies remain
    `cryptography>=41`.
15. Connections are keyed by `(scheme, host, port)` (a single endpoint today).
    A connection is checked out exclusively by one thread; pool bookkeeping is
    never locked during socket I/O, so POSTs across threads still overlap.
16. A default POST sends no `Connection: close` header, reads the full response
    body, and returns the connection to the pool only if it is still owned by the
    current PID, `will_close` is false, no `Connection: close` header was
    received, and capacity remains.
17. Pool miss, a full pool, or an idle connection older than
    `_IDLE_TTL = 30.0` seconds creates a fresh HTTPS connection (DNS + TCP +
    TLS). An expired connection is discarded on checkout. There is no background
    reaper thread or timer.
18. `_MAX_CONNECTIONS = 8` bounds retained idle connections, matching the batch
    concurrency default so an eight-item batch can reuse eight connections.
    Both limits are private module constants, patchable in tests.
19. **Stale-socket re-send rule (exact).** At most one re-send per POST is
    permitted, and only when **both** conditions hold: (a) the connection came
    from the pool (a reused connection, never a newly created one), and (b) **no
    response bytes were received** — the failure happened during connect, write
    or header read before `getresponse()` returned any bytes. There is no
    re-send after any response bytes (status, headers or body), after a fresh
    connection fails, after an HTTP error status, after invalid/non-object JSON,
    or after a request was accepted. The re-send uses a fresh connection and an
    identical payload. One `clock() + timeout` deadline covers both attempts;
    if no budget remains, raise instead of re-sending. This is transport-level
    stale-socket recovery, **not** a semantic retry, and no other retry exists.
20. Checkout and return are thread-safe. The pool records an owner PID: on a PID
    change it drops inherited connections without closing or shutting down any
    parent-owned socket, and creates fresh ones lazily. `shutdown()` and the
    atexit handler are PID-aware and only touch connections owned by the calling
    process; an `after_in_child` hook is registered where available.
21. Error mapping and messages are identical to `default_http_post`: HTTP status
    errors → `DerivationServiceError("HTTP <code> from /api/urlkey")`; transport
    failures → `"network failure calling /api/urlkey: ..."`; bad JSON →
    `"/api/urlkey returned invalid JSON"` / `"... non-object response"`. No new
    error class, no traceback text, and `KeyboardInterrupt`/`SystemExit`
    propagate.
22. `http_post=` injection wins with no pool created or consulted. Separately, a
    name-level override of `_api.default_http_post` also wins: the selector calls
    the replacement with `(url, payload, timeout)` whenever
    `_api.default_http_post` is no longer the original function object, and no
    pool is consulted. This preserves the existing monkeypatch seam without
    changing the verbatim function.
23. CLI source, output, flags, exit codes and lifecycle are unchanged. CLI tests
    that patch `default_http_post` continue to work through Behaviour 22.
24. Existing `urllib.request.urlopen`-based tests of `default_http_post` continue
    to pass unchanged: that function is not modified.

## Examples (input → expected)
| input / situation | expected |
|---|---|
| 3 tokens whose fake POSTs finish in reverse order | 3 outcomes in input order, each with its own correct URL |
| 3 tokens, item 2 raises `InvalidCloakDataError` | items 0 and 2 `ok=True`; item 1 `ok=False, error is` that exact exception; no abort |
| 5 tokens with fake bridge/POST | 1 Node spawn, 10 framed lines (`blind`,`finalize` ×5), 5 POSTs |
| `decrypt_tokens([])` | `[]`, zero executor creations, zero spawns, zero POSTs |
| `decrypt_tokens(10 tokens, max_workers=3)` | `_make_pool` called with `3`; 10 outcomes in order |
| `decrypt_tokens(..., max_workers=0)` | `ValueError` before any spawn, executor or POST |
| `decrypt_tokens(..., bridge=fake, http_post=fake)` | injected callables called twice/once per item; zero library spawns, zero pool connections |
| `timeout=7` | POST spy records `7`; bridge read deadlines shrink from the single `clock()+7` budget |
| fake item raises `KeyboardInterrupt` | propagates out of the batch call; no outcome list returned |
| `getpid` changed between two batch calls | child uses fresh worker and fresh pool; inherited objects record zero close/terminate/kill/wait |
| 3 sequential default POSTs, fake connection stays open | 1 connection created, 3 `request` calls, no `Connection: close` header |
| 3 sequential default POSTs, fake response has `will_close=True` | 3 connections created; closed connections not reused |
| reused connection raises `RemoteDisconnected` before any response bytes | exactly one re-send on a fresh connection, identical payload, one POST deadline |
| connection raises after `getresponse()` returned a status | no re-send; `DerivationServiceError` |
| newly created connection fails before response | no re-send; `DerivationServiceError` |
| HTTP 503 / non-object JSON | `DerivationServiceError` with the verbatim message; no re-send |
| `http_post=` injected on a default batch call | `_http_pool` never consulted; no connection created |
| `_api.default_http_post` monkeypatched | patched function called for each default POST; zero pool connections |
| child PID calls `_http_pool.shutdown()` after fork | inherited connection untouched (zero close), child pool creates its own later |
| 8 concurrent default POSTs (barrier fake) | 8 distinct connections, never two threads on one connection; no global lock held during I/O |

## Errors
- `InvalidCloakDataError`, `NodeBridgeError`, `PoprfRejectedError`,
  `DerivationServiceError`: unchanged, captured per item in `DecryptOutcome.error`
  by identity for batch calls; raised exactly as before for single calls.
- `DecryptError("unexpected batch failure: ...")`: wraps any non-`DecryptError`
  `Exception` raised inside a batch item; message ≤ 300 characters.
- `ValueError`: invalid `max_workers`, raised before any side effect.
- `DerivationServiceError` only for pooled-path failures, with the same messages
  as `default_http_post`; the stale-socket re-send produces no new error type.
- `KeyboardInterrupt`, `SystemExit`, `GeneratorExit` always propagate. No
  traceback text is ever placed in an outcome or error message.

## Out of scope
- Cross-token batching (`blindBatch` / `finalizeBatch`): `info` derives from the
  per-token `sid = token[:40]` and one `info` per batch is cryptographically
  wrong. Never propose or implement it.
- Result caching, deduplication, or reuse of bridge states/blinded elements
  across tokens; request-ID pipelining; more than two bridge ops or one POST per
  token.
- New dependencies of any kind; HTTP/2; changes to `pyproject.toml` dependencies.
- Any CLI change: source, output format, flags, exit codes, worker lifecycle.
- Any change to `poprf_bridge.mjs`, the vendored WASM, or `_assets/`.
- Changing `decrypt_token` / `decrypt_url` signatures, validation, payloads, or
  typed-error semantics.
- Any change to the user's SearXNG patch or other downstream integration code.
- Semantic retries, retry budgets, backoff, rate limiting, or re-sends other
  than the exact stale-socket case in Behaviour 19.
- Pooled behaviour on the injected `http_post` path; changes to the verbatim
  `default_http_post`; changes to `CONTRACT.md` (offline scaffold) or the
  observe-only CLI contract.
- External network calls in tests or verification; fakes only.

## Implementation guidance (nonbinding)
- Put the batch surface in `src/brave_url_decloak/decrypt/_api_batch.py` and the
  pool in `src/brave_url_decloak/decrypt/_http_pool.py`; re-export the three new
  names from `decrypt/__init__.py`. Do not edit `_api.py` except the single
  default-selection line and the new selector.
- Resolve `decrypt_token`/`decrypt_url` through `getattr(_api, name)` inside each
  worker; use `executor.map` with a guard that catches `Exception` only. Do not
  make the guard catch `BaseException`.
- Capture the original `default_http_post` object once at `_api` module load so
  the selector can do the Behaviour-22 identity check.
- Keep connection creation outside the pool lock; hold the lock only for pop,
  insert and expiry bookkeeping. Apply the remaining POST deadline to connect,
  write, headers and body read so the re-send cannot exceed the original
  `timeout`.
- Freeze the tests before implementation; the implementer may not edit `tests/`.

## Verification plan (nonbinding, fully local — no network, no real Node)
- Generate signed tokens locally with the pattern in `tests/helpers.py`; inject
  `_api_runtime._new_process` and `_http_pool._new_connection` fakes, and patch
  `_api._default_http_post` or `default_http_post` as required. Patch `clock` in
  `_api_runtime` and `_http_pool` for deterministic deadline assertions.
- **Serial vs parallel:** five tokens with a fake POST that sleeps 0.05 s;
  compare a serial `decrypt_token` loop against `decrypt_tokens`. A barrier fake
  with two POSTs in flight proves overlap deterministically; a generous ratio
  assertion (`t_parallel < 0.6 * t_serial`) is a secondary check only. Assert
  identical outcome values and call counts in both modes.
- **Warm vs cold:** first batch records one Node spawn; second batch records
  zero. Pool warm path creates one connection for N sequential POSTs; cold path
  with fake `will_close=True` creates N connections. Assert no pool state is
  created on the injected path.
- **Stale rule matrix:** fake reused connection failing before response bytes →
  exactly one re-send with byte-identical payload on a fresh connection; failure
  after any response bytes, fresh-connection failure, HTTP error, bad JSON and
  exhausted deadline → zero re-sends. Assert one `clock()+timeout` budget.
- **Fork/thread assertions:** patch `getpid` in both runtime modules; assert
  zero teardown calls on inherited objects and lazy fresh creation. Eight-way
  barrier POST fake asserts distinct connections and no lock held during I/O.
- **Injection and validation:** assert no worker and no pool with injected
  callables, `ValueError` on bad `max_workers`, typed-error identity in outcomes,
  `KeyboardInterrupt` propagation, and exact signatures.
- Run `python3 -m pytest tests/ -q`; the whole existing suite must stay green
  with only the exact-export assertion updated. Apply the lazy-TDD mechanical
  gate (red-for-the-right-reason, diff-scoped mutation score ≥ 60%, raise toward
  80% for the pool's re-send branch) and an independent critic pass that never
  sees the implementation.
