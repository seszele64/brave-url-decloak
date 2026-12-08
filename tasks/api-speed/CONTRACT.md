# Contract: Transparent warm Node bridge for the default decrypt API

## Promise
A plain `decrypt_token(token)` or `decrypt_url(url)` call — with no injection, flag,
config, or caller patch — reuses one long-lived Node POPRF worker per serving Python
process, eliminating the per-call process/WASM startup cost while leaving the public
API, validation, typed errors, CLI behaviour, and network latency unchanged.

## Interface

### Public surface (binding; unchanged from baseline)
- `decrypt_token(token: str, *, http_post: HttpPost | None = None,
  bridge: Bridge | None = None, timeout: float = DEFAULT_TIMEOUT) -> str`
- `decrypt_url(url: str, **kwargs) -> str`
- Exceptions: `DecryptError`, `InvalidCloakDataError`, `NodeBridgeError`,
  `PoprfRejectedError`, `DerivationServiceError`; exports from
  `brave_url_decloak.decrypt` are unchanged.
- `default_bridge(payload: dict, *, timeout: float = DEFAULT_TIMEOUT) -> dict`
  remains available, with identical one-shot behaviour and messages; it is now the
  conservative fallback.
- `default_http_post(url: str, payload: dict, timeout: float) -> dict` is unchanged.

### Allowed test observation seams (binding; the only extra boundaries tests may touch)
Tests must not read `src/`. They may monkeypatch exactly these boundaries:
- `_api.default_bridge(payload, *, timeout=...)` — one-shot fallback; records calls.
- `_api.default_http_post(url, payload, timeout)` — records POSTs.
- `_api._default_bridge_call(timeout)` — returns the `Callable[[dict], dict]` chosen
  for the default path; monkeypatch to inject a spy bridge without Node.
- `_api_runtime.get_default_bridge()` — process-wide singleton accessor.
- `_api_runtime._new_process(bridge_path)` — process factory; injects a fake with
  `write_line(bytes)`, `read_line(timeout) -> bytes`, `close()`.
- `_api_runtime.getpid` — module-level callable (default `os.getpid`); patch to a
  different value to simulate a post-fork child.
- `_api_runtime._register_at_fork` — thin wrapper over `os.register_at_fork` (or
  `None` where unavailable); patch to capture the `after_in_child` hook.
- `_api_runtime.clock` — module-level monotonic clock; patch for deterministic
  deadline assertions.
- `_api_runtime.shutdown()` — atexit handler; callable directly in tests.
- Returned bridge object: `__call__(payload, *, timeout)`, `close()`, and
  `reset_after_fork()` (direct fork-state observation).
- Existing CLI seams stay stable: `_cli_runtime._new_process`, `_cli_runtime._make_pool`,
  `_cli_runtime.PersistentBridge`, `_cli_runtime.CliRuntime`.
- `os.register_at_fork` + `importlib.reload` — the only workable route to capture the
  `after_in_child` hook, because a patch on the module-level `_register_at_fork`
  wrapper is discarded by a reload. A test that uses this route MUST save and restore
  the reloaded module's `_register_at_fork` attribute (for example in a `finally`
  block) so no recorder mock leaks into later tests.

## Behaviours
1. **Transparent warm default.** With no `bridge` supplied, `decrypt_token` and
   `decrypt_url` use one lazily created, process-wide persistent Node worker: the
   first call starts it, later calls reuse it. No opt-in flag, config, or user patch.
2. **Same per-token protocol.** Each token still issues exactly two bridge requests
   (`blind`, then `finalize`) with unchanged payload shapes and exactly one
   `http_post`; no cross-token batching op is ever sent to the worker.
3. **Unchanged public surface and validation.** Signatures, keyword-only parameters,
   defaults, exports, and exception classes are identical. Parsing, Ed25519 check,
   reply-shape checks, base64/length checks, and AES-GCM decryption are unchanged and
   fail closed.
4. **Injection wins.** If any `bridge` callable is supplied, behaviour is exactly the
   baseline one-shot path: the library creates no Node process and no singleton, the
   injected bridge is called twice, and its typed errors pass through unchanged.
5. **Serialized bridge I/O, parallel HTTP.** A per-worker lock is held only around
   write + read + parse for one request and released before `http_post`, so different
   calls' HTTP POSTs may overlap. No pipelining or two in-flight requests on one pipe.
6. **Per-call deadline.** A single `clock() + timeout` deadline bounds the whole
   bridge stage (lock wait, write, read) of ONE bridge operation — one `blind` or one
   `finalize`. A token's total budget is therefore two bridge stages plus one
   `http_post`, as before. Lock acquisition is bounded by the remaining time; expiry
   before a reply raises `NodeBridgeError`. `http_post` still receives the original
   `timeout`. No retry of a failed op.
7. **Bounded write/read and worker reset.** Requests are newline-framed; reads
   accumulate to `\n` under `select` with the remaining time. EOF, invalid JSON,
   non-object JSON, `ok:false`, read timeout, or write timeout raise `NodeBridgeError`
   with a message bounded to about 300 characters, kill/reset the worker, and let the
   next call start fresh.
8. **Conservative platform fallback.** Where pipe `select` or fork hooks are
   unavailable (non-POSIX), the default path calls one-shot
   `default_bridge(payload, timeout=timeout)` instead of the persistent worker.
   Missing `node` or a spawn failure raises `NodeBridgeError` as before; no fallback
   masks a genuine launch fault.
9. **Pre-fork safety — warmed parent.** If the PID differs from the worker owner's,
   the child resets with a fresh lock (never acquiring the inherited lock) and drops
   the inherited worker without `close/terminate/kill/wait`, starting its own worker
   lazily on first use. `after_in_child` does this eagerly where available; the PID
   check covers all other paths.
10. **Pre-fork safety — inherited teardown.** The single atexit handler and `close()`
    only tear down a worker owned by the current PID. In a child that inherited a
    warmed parent's worker, both are no-ops for that worker: no signal, no reap, no
    pipe close on the parent's worker.
11. **CLI unchanged.** `CliRuntime`, `main`, usage/help/no-args codes, one worker per
    CLI run, `min(n, 8)` pool, input-order output, call-time `globals()` resolution,
    and single-arg fake compatibility are unchanged. The CLI injects a bridge and
    therefore never uses the new default singleton.
12. **Stable seams.** The enumerated observation seams exist and behave as specified,
    allowing deterministic tests with no Node process and no network.

## Examples (input → expected)
| situation | expected |
|---|---|
| one plain `decrypt_token(tok)` with fake process + fake POST | 1 process spawn, 2 lines (`blind`,`finalize`), 1 POST, correct URL |
| two plain calls in one process | still 1 spawn total, 4 lines, 2 POSTs |
| `decrypt_token(tok, bridge=fake)` | 0 library spawns, injected bridge called twice; no singleton touched |
| worker replies `{"ok":false,"error":"no"}` | `NodeBridgeError("no")`, worker killed, next call starts fresh, no retry |
| `getpid` changes between two calls (fork simulation) | fresh lock, zero closes/signals on inherited worker, new spawn in child |
| child `close()` or `shutdown()` after fork | inherited parent worker untouched (`close_count == 0`, no terminate/kill/wait) |
| non-POSIX platform flag | `default_bridge` called once per op with the same `timeout` |
| call A in HTTP, call B waiting on lock | B's bridge call serialized after A's, but A's and B's HTTP intervals overlap |
| lock wait longer than `timeout` | `NodeBridgeError`, worker never touched, no spurious reset |

## Errors
- `NodeBridgeError` — spawn `OSError`/`SubprocessError`; lock-wait, write, or read
  deadline expiry; EOF before a full line; invalid JSON; non-object reply; any
  `ok:false` reply. Message bounded (about 300 chars); transport failures reset the
  worker; lock-wait expiry does not (the worker was never contacted).
- `InvalidCloakDataError`, `PoprfRejectedError`, `DerivationServiceError` — exactly as
  baseline, originating only from `decrypt_token`'s existing checks and injected
  transports; no new failure class or weakened validation.
- Calling the bridge after `close()` raises `NodeBridgeError`.

## Out of scope
- Cross-token batching, request-ID pipelining, result caching, HTTP keep-alive or
  pooling, new dependencies, and any change to SearXNG or other user patches.
- Any CLI behaviour, batching, lifecycle, or output change; any `.mjs` change;
  any vendored WASM change.
- New public flags, options, or configuration surface.
- A native persistent path on non-POSIX platforms (one-shot fallback instead).
- Editing `CONTRACT.md` or its no-network guarantees.
- External network calls in tests or verification; real Brave endpoints are never hit.

## Implementation guidance (nonbinding)
- Add `src/brave_url_decloak/decrypt/_api_runtime.py`; lazily import
  `_cli_runtime.PipeProcess` for the wire protocol (no duplicated select loop).
- Change a single default-selection line in `_api.py`; keep `default_bridge` verbatim.
- Register one module-level atexit handler, not a per-instance one, and make it
  PID-aware. Keep `_owner_pid` alongside the worker.
- Suggested deadline split: `remaining = max(0, deadline - clock())` recomputed before
  lock acquire, before write, and before every read.
- Freeze the test author's context first; the implementer may not edit `tests/`.

## Verification plan (nonbinding)
- Replace `tests/test_cli_speed.py:991-996` (byte-hash test) with behaviour tests:
  exact `inspect.signature` of `decrypt_token`/`decrypt_url`, one worker for N calls,
  injection bypass, typed-error pass-through, fork reset, and bounded timeout.
  Do **not** re-pin the hash.
- Retarget `tests/test_decrypt.py:156-165` to observe timeout through
  `_default_bridge_call`/the new bridge seam.
- Run `python3 -m pytest tests/ -q` (baseline 280); CLI and JS protocol tests must
  stay green with zero CLI edits.
- Local warm/cold check with a fake POST of fixed latency: the warm/cold delta must
  track saved Node spawns while the HTTP interval stays identical. An optional
  real-Node blind-op probe (`skipif node missing`) records ~26 ms/op saved; make no
  external calls.
