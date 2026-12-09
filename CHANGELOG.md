# Changelog

All notable changes to `plus4u_login.py`. Versions follow
[Semantic Versioning](https://semver.org/); the version is in
`plus4u_login.__version__` and `python -I plus4u_login.py --version`.

## 1.2.1 - 2026-12-08

### Added

- **The Node.js variant shares the token cache.** `nodejs/plus4u-login.mjs`
  reads and writes the same entry, format and Windows lock. From now on a change
  to any of them must be made in both tools in the same release.

### Fixed

- **A value that `secret-tool` would cut is not stored.** `secret-tool store`
  reads at most 8192 bytes of stdin, drops the rest and still exits 0. A longer
  cache entry is now refused with `Warning: the token was not cached`, and the
  older entry is deleted, so it is not returned in place of the new sign-in.
  Until now such an entry was stored cut, read as missing, and every call signed
  in again without saying why. Entries today are about 2 KB.

## 1.2.0 - 2026-12-06

### Changed

- **PKCE is required.** A provider that does not list `S256` in
  `code_challenge_methods_supported` is refused before the browser opens. Until
  now the tool signed in without PKCE in that case.
- **The cache has a format version.** Entries carry `"version": 2` and older
  entries are ignored, so the first call after the upgrade signs in again.
- **`logout` fails without a secret store.** It exits with code 1 and
  `Cannot confirm token removal`, instead of reporting a removal that did not
  happen.
- **A token must be usable for more than five minutes.** A freshly issued token
  with less lifetime left is neither cached nor returned.
- **An `id_token` must contain a numeric `exp` claim.** `expires_in` alone is
  accepted only for the `access_token` fallback.
- **The browser is started by a helper process.** The tool runs
  `sys.executable -I -c ...` with stdin, stdout and stderr on the null device
  and waits up to 10 seconds for it. It no longer redirects its own standard
  descriptors, so other threads of a host application keep their output. If the
  helper fails, the tool says so and the sign-in continues with the printed URL.
- **`--timeout`** is documented as the time to wait for the browser callback.
  Discovery, the token exchange and the secret store take additional time.

### Added

- **Windows: a lock for the cache.** Reads, writes and deletes of the cached
  token are serialized between threads and processes by a lock on the empty
  file `%LOCALAPPDATA%\plus4u-login\cache.lock`. The token is never written
  there.

## 1.1.1 - 2026-12-06

### Fixed

- **A process without stderr got messages on stdout.** With stderr missing (for
  example `2>&-`), the messages were written to stdout in front of the token.
  They are now dropped.
- **A missing standard descriptor broke the browser launch.** With stdin or
  stderr missing, the browser could inherit the token pipe, and stdout could end
  up on the null device, so the token was lost with exit code 0.
- **`token` without stdout** exits with code 2 instead of failing with
  `AttributeError`.
- **An authorization endpoint that already has a query** gets the parameters
  appended with `&` instead of a second `?`.

### Changed

- **A token must consist of three base64url parts.** Anything with white space
  or control characters is refused.
- **Windows: the chunk index carries a SHA-256 of the value.** Parts that do
  not match count as "no cached token". A chunked token cached by 1.1.0 is
  ignored once.
- **The sign-in is awaited in short steps**, so that Ctrl+C stays responsive.

### Added

- CI runs the suite on Windows with Python 3.8.
- README: shared computers, concurrent sign-ins, the stdout contract.

## 1.1.0 - 2026-12-06

### Added

- **The `id_token` is checked.** Its `iss` claim must equal `PLUS4U_OIDC_URI`
  and its `aud` claim must name the client ID, or the sign-in fails.

## 1.0.0 - 2026-12-06

The first version with a version marker.

### Added

- `__version__` and `--version`.
- **PKCE with S256** whenever the provider advertises it.
- **The discovery document is checked:** its `issuer` must equal
  `PLUS4U_OIDC_URI`.
- A lint job in CI, with `ruff` configured for Python 3.8; the GitHub actions
  are pinned to commit hashes.

### Fixed

- The callback records the result before it answers the browser, so a browser
  that hangs up early does not lose the sign-in.
- The callback reply no longer names the Python version.
- Windows: `logout` and overwriting remove every chunk entry, even when the
  main entry is damaged; a value is never split inside a character that takes
  two UTF-16 units.
- The browser opens in a process without standard streams (`pythonw.exe`, a
  service).
- A deeply nested cache entry counts as "no cached token" instead of crashing.
- The hint to install `secret-tool` is shown only on Linux.

## Before 1.0.0 - 2026-11-23

- The initial tool: browser sign-in with a loopback callback, the token cache
  in Windows Credential Manager, macOS Keychain and Linux Secret Service, the
  commands `token`, `status` and `logout`.
- Starting the callback server does no reverse DNS lookup.
