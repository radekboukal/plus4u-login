# Changelog

All notable changes to the Node.js variant, `plus4u-login.mjs`. Versions follow
[Semantic Versioning](https://semver.org/); the version is in `VERSION` and
`node plus4u-login.mjs --version`.

## 1.0.2 - 2026-12-08

### Fixed

- **A value that `secret-tool` would cut is not stored.** `secret-tool store`
  reads at most 8192 bytes of stdin, drops the rest and still exits 0. A longer
  cache entry is now refused with `Warning: the token was not cached`, and the
  older entry is deleted, so it is not returned in place of the new sign-in.
  Until now such an entry was stored cut, read as missing, and every call signed
  in again without saying why. Entries today are about 2 KB. The same change is
  in plus4u_login.py.

## 1.0.1 - 2026-12-07

### Fixed

- **Long tokens are cached on macOS.** The value no longer goes through
  `security -i`, which reads at most 4095 characters per line and so refused
  values over about 2000 bytes. A JavaScript for Automation helper in
  `/usr/bin/osascript` now reads, writes and deletes the keychain item with
  `SecItem*`, the value as raw bytes on its stdin, never in argv. Service,
  account and stored bytes stay as before, so the cache is still shared with
  plus4u_login.py. New items trust `/usr/bin/osascript`; an item cached by
  1.0.0 trusts `/usr/bin/security`, so the first read after the upgrade asks
  once.
- **A failed macOS keychain write no longer leaves the older entry**, which
  could hold the token of another identity. The entry is deleted when the
  keychain allows it; the warning says when it could not be. A write is not
  read back, as in plus4u_login.py, so a newer token that the Python tool
  writes at the same moment is kept.

## 1.0.0 - 2026-12-07

### Added

- **Node.js variant of plus4u_login.py 1.2.0** with the same commands, options,
  exit codes and configuration, and an asynchronous `getToken()`. No
  dependencies.
- **The token cache of plus4u_login.py**, shared with it: Windows Credential
  Manager through a Windows PowerShell 5.1 helper, the macOS Keychain through
  `/usr/bin/security`, and the Linux Secret Service through `secret-tool`.
