# Contract: CLI-only speed optimization (A + B)

## Promise
`brave-decrypt` can decrypt many tokens/URLs concurrently with **one** long-lived Node POPRF worker per CLI run, without changing the programmatic API or the CLI's output/exit-code contract.

## Interface

**Unchanged (do not touch):** `src/brave_url_decloak/decrypt/_api.py` — all signatures, seams, strings, call counts, typed errors. `decrypt_token` / `decrypt_url` keep using the one-shot `default_bridge`; they remain reentrant.

**1. `src/brave_url_decloak/decrypt/_assets/poprf_bridge.mjs` (modify)**
- `reply(payload)` — append `"\n"` to the JSON string.
- Replace the one-shot `"end"` handler (lines 20‑58) with a persistent line dispatcher:
  - `let input = ""`; `"data"` accumulates; split on `"\n"` in a `while` loop; call `handleLine(line)` per complete line.
  - `handleLine(line)` = existing `JSON.parse` + `blind`/`finalize` dispatch, wrapped in try/catch.
  - On error (including `initError`, unknown op, bad JSON): `reply({ok:false, error})` **without** setting `process.exitCode` and without exiting.
  - `"end"` with non-empty leftover `input.trim()` → one best-effort `ok:false` reply, then natural exit.
- `initSync` stays at module load (once per process); ops, fields and base64 shapes identical.

**2. New `src/brave_url_decloak/decrypt/_cli_runtime.py`** (private, CLI-only)
```python
_MAX_WORKERS = 8

class PipeProcess:                       # wraps one `node poprf_bridge.mjs`
    def write_line(self, data: bytes) -> None: ...
    def read_line(self, timeout: float) -> bytes: ...
    def close(self) -> None: ...

def _new_process(bridge_path: Path) -> PipeProcess: ...   # monkeypatch seam
def _make_pool(max_workers: int) -> Executor: ...         # monkeypatch seam

class PersistentBridge:
    def __init__(self, bridge_path: Path = _api._BRIDGE, *,
                 timeout: float = _api.DEFAULT_TIMEOUT,
                 process_factory: Callable[[Path], PipeProcess] | None = None) -> None: ...
    def __call__(self, payload: dict) -> dict: ...        # Bridge-shaped
    def close(self) -> None: ...                         # idempotent
    # private: _lock: threading.Lock, _proc: PipeProcess | None,
    #          _ensure_started_locked(), _kill_locked(), _pending: bytes

class CliRuntime:
    bridge: PersistentBridge
    def __init__(self, *, timeout: float = _api.DEFAULT_TIMEOUT,
                 bridge: PersistentBridge | None = None) -> None: ...
    def __enter__(self) -> CliRuntime: ...
    def __exit__(self, exc_type, exc, tb) -> None: ...
    def map_items(self, work: Callable[[str], tuple[bool, object]],
                  items: Sequence[str]) -> list[tuple[bool, object]]: ...
    def close(self) -> None: ...
```
`map_items` uses `_make_pool(min(len(items), _MAX_WORKERS))` + `executor.map`, returning outcomes in input order.

**3. `src/brave_url_decloak/decrypt/cli.py` (thin wiring)**
```python
def _invoke_decrypt(fn: Callable, item: str, bridge: Bridge) -> str: ...
def _work_item(item: str, bridge: Bridge) -> tuple[bool, str | BaseException]: ...
def main(argv: list[str] | None = None) -> int: ...  # signature unchanged
```
`_work_item` resolves `decrypt_token`, `decrypt_url`, `_is_bare_token` via `globals()` **inside** the function (call-time lookup; no import-time/default binding). `_invoke_decrypt` passes `bridge=bridge` only when the resolved callable is `_api.decrypt_token` or `_api.decrypt_url` (identity check); otherwise it calls `fn(item)` with one argument so existing single-arg monkeypatched fakes keep working.

## Behaviours
1. Programmatic API is byte-for-byte unchanged: no edits to `_api.py`, two bridge calls + one POST per token, exact `info`/`input` strings, typed failures, timeout forwarded twice.
2. CLI usage/help/no-args paths return 2/0/1 exactly as today and create no pool and no Node process.
3. One `CliRuntime` per `main()` call: one lazily started `PersistentBridge`, one thread pool of `min(len(items), 8)` workers. No Node is spawned when all items are handled by monkeypatched fakes.
4. Output is one line per input item, in **input order**: `N. <result>` to stdout, `N. error: <message>` to stderr. Exit 1 if any failure, else 0. No traceback ever reaches the user.
5. Per-item work is a tagged outcome `(ok, value)`; `_work_item` catches `DecryptError` as-is and any other `Exception` as `DecryptError`. `executor.map` never raises during iteration, so a failed item never stops later items.
6. Exactly one Node process per CLI run; `blind` and `finalize` are separate requests per token (no cross-token `blindBatch`/`finalizeBatch` batching); states are round-tripped through payloads, so worker-side interleaving is safe.
7. One `threading.Lock` is held **only** around write+readline+parse for a single bridge request; it is released before the HTTP POST. Justification: bridge ops are microseconds vs. network latency, so serialization preserves most of the speedup while avoiding request-ID correlation and out-of-order-reply bugs. Pipelining is explicitly rejected.
8. Replies are newline framed; one request → one reply line; `ok:false` does not terminate the worker. `initSync` runs once per process.
9. Pipe reads are bounded by `select.select(..., remaining_timeout)` in a loop that accumulates bytes until `\n`; on timeout, EOF, invalid JSON, non-object, or `ok:false` the worker is killed and `_proc=None`, so the next call starts a fresh one. **No retry of the failed op** — that item fails closed; later items proceed.
10. Startup (`_new_process`) is under the same lock; failures are per-item `NodeBridgeError`. `close()` closes stdin, waits briefly, then terminates/kills, closes pipes and stderr tempfile; idempotent and also registered via `atexit`.

## Examples (input → expected)
| input / situation | expected |
|---|---|
| 3 tokens with fake delays 0.3/0.1/0.2 s | stdout exactly `1. …`, `2. …`, `3. …` in that order; wall time ≈ 0.3 s, not 0.6 s |
| fakes succeed, fail on item 2, succeed on item 3 | stdout lines 1 & 3, stderr `2. error: bad token`, exit 1 |
| 10 tokens | 1 `Popen(["node", …poprf_bridge.mjs])`, 20 bridge request lines, 10 POSTs |
| worker dies after token 1's blind | token 1 error line; token 2 starts a new worker and can succeed; exit 1 |
| `main(["--help"])` | usage on stdout, 0, zero Node processes |

## Errors
- `NodeBridgeError` for: `OSError`/`SubprocessError` on spawn (missing `node`), per-request `select` timeout, EOF before a full line, invalid/non-object JSON, and any reply with `ok:false` (message from `error`, bounded ~300 chars). This mirrors `default_bridge` exactly.
- `DecryptError` base for unexpected non-decrypt exceptions raised inside `_work_item` (`"unexpected CLI failure: …"`), preserving fail-closed CLI behaviour.
- Transport failures **always** kill/reset the worker; `PersistentBridge.__call__` after `close()` raises `NodeBridgeError`.
- `DerivationServiceError` / `InvalidCloakDataError` / `PoprfRejectedError` continue to originate only from `_api.decrypt_token` and pass through unchanged.

## Out of scope
- Any change to `_api.py`, its public flow, or the programmatic API; programmatic callers keep one-shot bridges.
- HTTP connection reuse / keep-alive / new HTTP dependencies (`pyproject.toml` stays `cryptography>=41` only). `default_http_post`'s fresh connection per POST is retained; parallelism is the optimization.
- Batching multiple tokens into one blind/finalize operation; request-ID pipelining; multiple in-flight requests on one pipe.
- Output buffering changes, streaming progress UI, retries, caching, rate limiting, new CLI flags.
- Editing `CONTRACT.md` (offline root package) or its no-network guarantees.
- Non-POSIX pipe timeout support (`select.select` on pipes is POSIX/Linux; target env is Linux).

## Plan (ordered; dependencies noted)
1. **Author new tests from this contract first** (lazy-tdd Step 0–2; separate context, no implementation visible). Cover: order under out-of-order completion; per-item error + continue; one Node process for N tokens; lock non-overlap; newline replies + `ok:false` liveness; timeout kill/restart; worker-death restart; no Node on help/no-args; cleanup. Freeze them before step 2.
2. **JS protocol change** (`poprf_bridge.mjs`) — prerequisite for step 3. Verify with a two-line stdin probe if Node is available; otherwise test the Python parser with fake transport lines.
3. **`_cli_runtime.py`** — `PipeProcess`, `_new_process`, `PersistentBridge` (lazy start, lock, `select` read loop, kill/restart, `atexit` + idempotent `close`), then `_make_pool` + `CliRuntime.map_items`. Depends on 2 for the real protocol; unit tests use `_new_process`/`_make_pool` seams so no real Node/network is needed.
4. **Wire `cli.py`** — `_invoke_decrypt` identity check, `_work_item` with `globals()` resolution and tagged outcomes, `main` using `with CliRuntime() as runtime:` and printing `map_items` results in order. Depends on 3. Keep `usage` strings and early returns verbatim.
5. **Green gate** — the entire `tests/test_decrypt.py` must stay green unchanged: call-count/strings group (:107‑134), timeout-forwarding (:156‑165), typed-failure group (:170‑257), and CLI group (:314‑369, including `test_cli_prints_one_line_per_item`, `test_cli_reports_failure_and_exit_1`, `test_cli_mixed_success_and_failure`, and the help/no-args/Bare-token parametrizations). `tests/test_decrypt.py` is read-only to the implementer.
6. **Smoke check** — run the CLI on two real tokens/URLs (network permitting) with `strace`-free instrumentation (e.g. monkeypatched `_new_process` logging) to confirm one Node spawn and N POSTs; compare wall time against the serial baseline.

## Gaps
- **WASM memory growth** over very long CLI runs (many tokens in one process) is unmeasured. Recommended default: no recycling now; optional future `_MAX_REQUESTS_PER_WORKER` recycle hook if profiling shows growth. Not blocking.
- Output is emitted after `map_items` completes, so a slow final item delays all printed lines (ordering preserved). Streaming-in-order via the `executor.map` iterator is a possible refinement, not required by the contract.
- `stderr` of the Node worker: recommend a `tempfile.TemporaryFile` (avoids pipe deadlock, preserves crash diagnostics in `NodeBridgeError`); `DEVNULL` is an acceptable simpler fallback if tests prefer. Decide before test authoring so messages are stable.

## Orchestrator decision
- Worker stderr is captured with `tempfile.TemporaryFile` (not a pipe, not `DEVNULL`) so crash diagnostics are preserved without deadlock risk.
- WASM recycling is out of scope for this change; buffered in-order output is acceptable.
