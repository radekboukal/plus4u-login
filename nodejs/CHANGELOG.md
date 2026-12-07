# Changelog

All notable changes to the Node.js variant, `plus4u-login.mjs`. Versions follow
[Semantic Versioning](https://semver.org/); the version is in `VERSION` and
`node plus4u-login.mjs --version`.

## 1.0.0 - 2026-12-07

### Added

- **Node.js variant of plus4u_login.py 1.2.0** with the same commands, options,
  exit codes and configuration, and an asynchronous `getToken()`. No
  dependencies.
- **The token cache of plus4u_login.py**, shared with it: Windows Credential
  Manager through a Windows PowerShell 5.1 helper, the macOS Keychain through
  `/usr/bin/security`, and the Linux Secret Service through `secret-tool`.
