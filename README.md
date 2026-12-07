# brave-url-decloak

An **offline investigation scaffold** for the structure of Brave's cloaked
search-result URLs. It is not a production decoder.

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

## Explicitly out of scope

- No network calls, Brave endpoints, or SearXNG changes.
- No full decloak: no clean URL is produced.
- No POPRF service/WASM, no key derivation, and no claim that end-to-end
  decryption of real Brave ciphertext works.
- No server TTL semantics beyond the client-side age check.

## Development

```sh
python3 -m pytest tests/ -q
```

The source uses a `src/` layout; `pyproject.toml` adds `src` to pytest's
`pythonpath` so the suite runs without a separate install step.
