# brave-url-decloak

An investigation scaffold for the structure of Brave's cloaked search-result
URLs. The root `brave_url_decloak` API stays **offline** and never produces a
clean URL; the separate `brave_url_decloak.decrypt` package performs full
programmatic decryption.

## What it does

- `extract_token(url)` pulls the token string out of a local cloak URL in
  either `/go/v1/<token>` or `/go/v1#<token>` form. It returns `None` when no
  cloak marker is present. It never produces a clean/uncloaked URL — the
  result is only the token, so the live result `url` stays cloaked.
- `parse_token(token)` strictly decodes an unpadded base64url token (minimum
  108 decoded bytes) into a `CloakToken` with the documented byte layout:
  marker, `nonce1`, little-endian `iat`, version, `sid` (first 40 token
  characters), flags (`index` = low 6 bits, `https` = `0x80`), GCM nonce,
  ciphertext, and the trailing 64-byte Ed25519 signature.
- `verify_signature(parsed, public_key=...)` checks Ed25519 over
  `b"urlcloak-ct-v1" + signed_payload` with a caller-supplied key. No key is
  embedded in this package.
- `validate_token(parsed, now=..., max_age_seconds=604800)` enforces only the
  seven-day client-side age check against the caller's `now`.
- `request_derivation_inputs(...)` exposes `sid`, `info`, and decimal `index`
  only — it builds no API request.
- `poprf_evaluate(...)` defines the observed one-element request/response
  shapes but always raises `NotImplementedError`.
- `aes_gcm_decrypt(...)` is a pure AES-GCM primitive over a synthetic key
  supplied by the caller, with no key derivation.

All failures downstream of extraction are typed exceptions
(`MalformedTokenError`, `UnsupportedVersionError`, `StaleTokenError`,
`InvalidSignatureError`); the functions fail closed and never return a
best-effort fallback.

## Out of scope for the offline root API

Everything above stays offline and network-free:

- No network calls, Brave endpoints, or SearXNG changes.
- No clean URL is produced; `poprf_evaluate(...)` always raises
  `NotImplementedError` and `aes_gcm_decrypt(...)` uses only a caller-supplied
  key.
- No POPRF service/WASM or key derivation in the root package.
- No server TTL semantics beyond the client-side age check.

## Full decryption (`brave_url_decloak.decrypt`)

The separate `decrypt` package derives the destination for a real cloak token.
It verifies the Ed25519 signature, blinds the token's `sid`/`index` with
Brave's bundled RFC 9497 POPRF WASM, makes **one** `POST` to Brave's
`/api/urlkey`, finalizes/proof-checks the response, and AES-GCM decrypts the
result. No login, cookies, browser, or clicks are involved.

Requires **Node.js >= 18** at runtime (only for the bundled POPRF bridge).

```python
from brave_url_decloak.decrypt import decrypt_token, decrypt_url

decrypt_token(token)                       # bare token
decrypt_url("https://search.brave.com/go/v1#<token>")
```

```sh
brave-decrypt <cloak-url-or-token> [<cloak-url-or-token> ...]
```

Errors are typed (`InvalidCloakDataError`, `NodeBridgeError`,
`PoprfRejectedError`, `DerivationServiceError`) and the flow fails closed.

The manual-confirmation observation CLI lives separately; see
`CONTRACT.observe-cli.md`. The reverse-engineered protocol is written up in
`~/Documents/brave-url-cloak-mechanism.md`.

## Development

```sh
python3 -m pytest tests/ -q
```

The source uses a `src/` layout; `pyproject.toml` adds `src` to pytest's
`pythonpath` so the suite runs without a separate install step.
