# brave-url-decloak

[![Python ≥ 3.10](https://img.shields.io/badge/Python-%3E%3D3.10-blue)](pyproject.toml) [![Node.js ≥ 18](https://img.shields.io/badge/Node.js-%3E%3D18-green)](#install)

Get the destination URL from a Brave Search cloaked link (`/go/v1/<token>` or
`/go/v1#<token>`) without opening that destination in a browser. The
`brave_url_decloak.decrypt` package does this programmatically; the root
`brave_url_decloak` API stays offline and never produces a clean URL.

## Install

You need Python 3.10 or newer, Node.js 18 or newer on your `PATH` (the decrypt
flow runs the bundled POPRF WASM through a local Node bridge), and `pip`.
`cryptography>=41` is installed for you as a dependency.

From a checkout (the project uses a `src/` layout):

```sh
git clone https://github.com/seszele64/brave-url-decloak.git
cd brave-url-decloak
python3 -m pip install -e .
```

To keep the install isolated, create a virtual environment first:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
```

Check that the CLI is available:

```sh
brave-decrypt --help
# usage: brave-decrypt <cloak-url-or-token> [<cloak-url-or-token> ...]
```

This installs both console scripts; the observer's Playwright dependency is
optional and is installed only with the `.[observe]` extra shown below.

## Example

The token below is a placeholder; replace it with a cloak URL or bare token you
want to resolve:

```sh
brave-decrypt 'https://search.brave.com/go/v1#EXAMPLE_FAKE_TOKEN_NOT_REAL'
```

A real token would print a line like this:

```text
1. https://example.com/path
```

The same call in Python:

```python
from brave_url_decloak.decrypt import decrypt_url

print(decrypt_url("https://search.brave.com/go/v1#EXAMPLE_FAKE_TOKEN_NOT_REAL"))
# -> https://example.com/path (illustrative)
```

`decrypt_token("...")` takes a bare token instead and also returns the
destination string. For each token, the flow verifies its Ed25519 signature,
blinds the token's `index` with the bundled POPRF WASM through Node.js, sends
one POST to Brave's key service at `https://search.brave.com/api/urlkey`,
finalizes and proof-checks the response, then AES-GCM decrypts the destination.
No login, cookies, browser, or clicks are involved, and one request is sent per
token — but the live Brave service must be reachable. Pass multiple cloak URLs
or bare tokens as arguments for one result line per input; `N. error: ...` goes
to stderr, with exit 1 if any input failed and 2 if no arguments were given.
Failures are typed (`InvalidCloakDataError`, `NodeBridgeError`,
`PoprfRejectedError`, `DerivationServiceError`) and fail closed instead of
returning a best-effort destination.

## Why I built it

I wanted the destination of Brave Search cloaked links without opening them in
a browser. The manual observer was the independent check: during development
its browser-observed destinations matched the decrypt results 3/3. I kept the
observer separate as a verification tool and kept the offline root API
network-free, so token structure remains auditable without calling Brave.

## Offline root API (`brave_url_decloak`)

Separate from decryption, the root package inspects token structure offline. It
makes no network calls and produces no destination:

- `extract_token(url)` returns only the token from `/go/v1/<token>` or
  `/go/v1#<token>`, or `None` when no cloak marker is present.
- `parse_token(token)` strictly decodes an unpadded base64url token (minimum 108
  decoded bytes) into a `CloakToken` with the documented byte layout: marker,
  `nonce1`, little-endian `iat`, version, `sid` (first 40 token characters),
  flags (`index` = low 6 bits, `https` = `0x80`), GCM nonce, ciphertext, and the
  trailing 64-byte Ed25519 signature.
- `verify_signature(parsed, *, public_key=...)` checks Ed25519 over
  `b"urlcloak-ct-v1" + signed_payload` with a caller-supplied key. No key is
  embedded in this package.
- `validate_token(parsed, *, now=..., max_age_seconds=604800)` enforces only the
  seven-day client-side age check.
- `request_derivation_inputs(...)` exposes `sid`, `info`, and decimal `index`
  only; it builds no API request.
- `poprf_evaluate(...)` defines the observed one-element request/response shapes
  but always raises `NotImplementedError`.
- `aes_gcm_decrypt(...)` is a pure AES-GCM primitive over a synthetic key
  supplied by the caller, with no key derivation.

Failures downstream of extraction are typed (`MalformedTokenError`,
`UnsupportedVersionError`, `StaleTokenError`, `InvalidSignatureError`); these
functions fail closed instead of returning a fallback. The offline API has no
POPRF/WASM or key derivation, no Brave endpoint or SearXNG integration, and no
claim about server-side TTL semantics — only the client-side age check is
modelled. The protocol is reverse-engineered from observed behaviour, so the
contract records what is not known rather than guessing. See
[`CONTRACT.md`](CONTRACT.md).

## Optional observer (`brave-observe`)

The observer is a separate manual verification and development tool, not part of
the decrypt path. It opens one to three supplied cloak URLs in a visible Chrome
window, lets you confirm each redirect by hand, and prints the final top-level
URL the browser reached, labeled `observed` — explicitly not canonical, decoded,
or verified. It decodes no tokens and runs no clicks or page scripts of its own.
It needs the optional Playwright extra (`python3 -m pip install -e '.[observe]'`)
and an installed Chrome; see
[`CONTRACT.observe-cli.md`](CONTRACT.observe-cli.md) for the exact behaviour,
output format, and limits.

## Development

```sh
python3 -m pytest tests/ -q
```

`pyproject.toml` adds `src` to pytest's `pythonpath`, so the suite runs from a
checkout without a separate install step.

## License

The project's own code and docs are MIT-licensed; see [`LICENSE`](LICENSE).
The bundled Brave POPRF/WASM assets under `src/brave_url_decloak/decrypt/_assets/`
carry their original third-party notices — `LICENSE-MIT` (Copyright (c) 2025
Brave Software, Inc.) and `LICENSE-APACHE` (Apache License 2.0) — reproduced
verbatim and not relicensed by this project.
