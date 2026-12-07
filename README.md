# brave-url-decloak

Get the destination URL from a Brave Search cloaked link (`/go/v1/<token>` or
`/go/v1#<token>`) without opening that destination in a browser. The
`brave_url_decloak.decrypt` package does this programmatically; the root
`brave_url_decloak` API stays offline and never produces a clean URL.

## Prerequisites

- Python 3.10 or newer (`requires-python = ">=3.10"` in `pyproject.toml`).
- `cryptography>=41`, installed with the package.
- Node.js 18 or newer at runtime: the decrypt flow runs the bundled POPRF WASM
  through a local Node bridge.
- Playwright and an installed Chrome are needed only for the optional observe
  CLI, not for decryption.

## Install

From a local checkout of this repository (the project uses a `src/` layout):

```sh
python3 -m pip install -e .
```

This provides the `brave-decrypt` and `brave-observe` commands.

## Decrypt from the CLI

The command below is illustrative: replace the placeholder with a real token or
cloak URL before running it.

```sh
brave-decrypt 'https://search.brave.com/go/v1#REPLACE_WITH_CLOAK_TOKEN'
```

The CLI accepts one or more cloak URLs or bare tokens. Its synopsis uses
angle-bracket placeholders, quoted here so a shell does not read them as
redirection:

```sh
brave-decrypt '<cloak-url-or-token>' ['<cloak-url-or-token>' ...]
```

Failures are reported as `N. error: ...` on stderr; the command exits 1 if any
input failed and 2 if no arguments were given.

## Python usage

Also illustrative — substitute a real token:

```python
from brave_url_decloak.decrypt import decrypt_token, decrypt_url

decrypt_token("REPLACE_WITH_BARE_TOKEN")
decrypt_url("https://search.brave.com/go/v1#REPLACE_WITH_CLOAK_TOKEN")
```

Both return the destination URL as a string. They verify the token's Ed25519
signature, blind the token's `index` with the bundled POPRF WASM through Node.js,
send **one** `POST` to Brave's key service at
`https://search.brave.com/api/urlkey`, finalize and proof-check the response,
then AES-GCM decrypt the result. No login, cookies, browser, or clicks are
involved — but decryption does depend on that live Brave service being
reachable; it is not an offline operation. Errors are typed
(`InvalidCloakDataError`, `NodeBridgeError`, `PoprfRejectedError`,
`DerivationServiceError`), and the flow fails closed rather than returning a
best-effort destination.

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
It needs the optional Playwright extra and an installed Chrome; see
[`CONTRACT.observe-cli.md`](CONTRACT.observe-cli.md) for the exact behaviour,
output format, and limits.

## Development

```sh
python3 -m pytest tests/ -q
```

`pyproject.toml` adds `src` to pytest's `pythonpath`, so the suite runs from a
checkout without a separate install step.
