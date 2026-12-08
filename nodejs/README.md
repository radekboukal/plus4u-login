# plus4u-login for Node.js

`plus4u-login.mjs` is the Node.js variant of [`plus4u_login.py`](../README.md). It
signs you in to Plus4U in the browser and hands the resulting token to your
application, on Windows, macOS and Linux. Like the Python tool, it is a single
file with no dependencies.

It shares the token cache with the Python tool: after you sign in with either
one, both use the cached token until it is about to expire. It has the same
commands, options, exit codes and configuration. The differences are listed in
[Differences from the Python tool](#differences-from-the-python-tool).

## Requirements

| OS | Node.js | Secret store (for the cache) | Notes |
|---|---|---|---|
| Windows | 22.15+ | Credential Manager, through the built-in Windows PowerShell 5.1 | Without PowerShell in Full Language Mode (AppLocker, WDAC), the tool works but signs in on every call. |
| macOS | 22.15+ | Keychain, through a JavaScript for Automation helper in `/usr/bin/osascript` | The keychain asks before one tool reads an item the other tool wrote last, and once after an upgrade from 1.0.0. |
| Linux | 22.15+ | Secret Service through `secret-tool` (`apt install libsecret-tools` or `dnf install libsecret`) | Needs a desktop session (D-Bus). Without `secret-tool` it works, but signs in on every call. |

Nothing needs to be installed: there is no `npm install` step.

## Using it from your application

### From any language: run it and read stdout

The token goes to **stdout** with no trailing newline. All messages, including
the sign-in URL, go to **stderr**.

```powershell
$token = & node C:\path\to\plus4u-login\nodejs\plus4u-login.mjs token
```

```bash
TOKEN="$(node /path/to/plus4u-login/nodejs/plus4u-login.mjs token)"
```

`token` writes only to a pipe or a socket. It refuses a terminal or a file and
exits with code 2. Do not merge stderr into stdout (`2>&1`).

### From Node.js: import it

```js
import { getToken, LoginError } from "/path/to/plus4u-login/nodejs/plus4u-login.mjs";

const token = await getToken(); // from the cache, or signs in through the browser
```

```js
getToken({ force = false, useCache = true, openBrowser = true, timeoutS = 300 } = {}) -> Promise<string>
```

- It rejects with `LoginError` when no token can be obtained.
- It writes messages to stderr and waits up to `timeoutS` seconds for the browser
  callback. Discovery, the token exchange and the secret store take additional
  time.
- The secret store calls are synchronous child processes; on Windows each takes
  about half a second. GUI applications should call `getToken()` from a worker.
- It returns only the token. For the identity and the expiry, run `status`.
- CommonJS code on Node.js 22.12 or newer can `require()` it.

Send the token as `Authorization: Bearer <token>` to Plus4U / uuApp endpoints.

## Commands

```bash
node plus4u-login.mjs token [--force] [--no-cache] [--no-browser] [--timeout SECONDS]
node plus4u-login.mjs status
node plus4u-login.mjs logout
node plus4u-login.mjs --version
```

| Command / option | What it does |
|---|---|
| `token` | Writes a token that stays valid for at least 5 more minutes to stdout, from the cache or after signing in. |
| `--force` | Signs in even if a valid token is cached. |
| `--no-cache` | Neither reads nor writes the secret store. |
| `--no-browser` | Does not open the browser; open the URL printed on stderr yourself. |
| `--timeout SECONDS` | Seconds to wait for the browser callback (default 300, a positive integer). |
| `status` | Prints JSON with `authenticated`, `uuIdentity`, `expiresAt` and `store`. Never prints the token. |
| `logout` | Removes the cached token, for both tools. Exit code 1 if the secret store is unavailable. |
| `--version` | Prints `plus4u-login-node <version>`. |

| Exit code | Meaning |
|---|---|
| 0 | Success. For `status`, a usable token is cached. |
| 1 | Error, explained on stderr. For `status`, also "no usable token cached". |
| 2 | Invalid usage, or `token` refused because stdout is not a pipe. |
| 130 | Cancelled with Ctrl+C. |

## Configuration

`PLUS4U_OIDC_URI`, `PLUS4U_OIDC_CLIENT_ID` and `PLUS4U_OIDC_CLIENT_SECRET`, with the
same defaults and meaning as in the [Python README](../README.md#configuration).

## The shared cache

Both tools use the same entry (service `plus4u-login`, account `token`), the same
JSON format and, on Windows, the same lock file
`%LOCALAPPDATA%\plus4u-login\cache.lock`. A token cached by one tool is used by the
other, and `logout` in either removes it for both. The format, the Windows chunk
layout and the lock must therefore change in both tools in the same release.

## Differences from the Python tool

| Topic | Node.js variant |
|---|---|
| Windows cache access | Each read or write starts Windows PowerShell 5.1 (about 0.5 s), which calls Credential Manager through P/Invoke. The script and the token travel only over the process's command line (script) and pipes (token); the token is never on a command line. |
| Windows event log | PowerShell records the helper script as a suspicious script block (event 4104, level Warning, `Microsoft-Windows-PowerShell/Operational`) on every run, even without a logging policy. The event never contains the token. Security monitoring that collects these events will see it. |
| Constrained Language Mode | Under AppLocker or WDAC, PowerShell refuses the helper and the Node tool runs without a cache, with a warning. |
| macOS cache | Each read, write or delete runs a short JavaScript for Automation script in `/usr/bin/osascript` that calls `SecItemCopyMatching`, `SecItemUpdate`/`SecItemAdd` or `SecItemDelete`. The value goes in as bytes on its stdin, never on a command line, and there is no length limit. An item trusts the program that wrote it last (`/usr/bin/osascript` for the Node tool, the Python binary for the Python tool), so the keychain asks when the other tool reads it; with both tools in use it can ask after each new sign-in. Items cached by version 1.0.0 trust `/usr/bin/security`, so the first read after the upgrade asks once. A write that fails deletes the older entry. |
| Callback port on Windows | Not bound with `SO_EXCLUSIVEADDRUSE`. PKCE and the `state` check keep a code taken by another process useless. |
| Isolation | Node.js always honours `NODE_OPTIONS` and `NODE_EXTRA_CA_CERTS`; there is no equivalent of `python -I`. The tool warns when `NODE_OPTIONS` is set. |
| Certificates | The system store (`tls.getCACertificates("system")`) plus `NODE_EXTRA_CA_CERTS`. |
| Library API | `getToken()` is asynchronous. |

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `Refusing to write the token: stdout must be a pipe ...` | Capture the output, or call `getToken()`. |
| `Warning: cannot read the token cache (Windows Credential Manager): PowerShell runs in Constrained Language Mode` | AppLocker or WDAC restricts PowerShell. The tool signs in on every call. |
| `Warning: cannot read the token cache ...: the credential cache is locked by another process` | Another process held the cache lock for more than 15 s. Run it again. |
| `Warning: the token was not cached (macOS Keychain): ...` | The keychain refused the write, for example because it is locked or you denied access. The older cached token is deleted when the keychain allows it; otherwise the message ends with `the older entry could not be deleted (...)`, or `the older entry was not deleted` after a dialog that nobody answered within 120 s. Run `logout` once the keychain is unlocked. |
| `Warning: the token was not cached (Secret Service (secret-tool)): secret-tool stores at most 8192 bytes; the value has ...` | The cache entry is longer than `secret-tool` can store. The older entry is deleted; if it could not be, the message ends with `the older entry could not be deleted (...)`. Every call signs in. |
| `Warning: no OS secret store found; the token is not cached. Install secret-tool to cache it.` | Linux without `secret-tool`. |
| `Browser login timed out`, `Invalid OAuth state`, `Sign-in failed: ...`, `HTTP 3xx from ...`, `Cannot reach ...`, issuer and client errors | As in the [Python README](../README.md#troubleshooting). |

## Security notes

The protections of the Python tool apply:

- The token goes only to a pipe or to the caller.
- The browser is started with null streams.
- A token must be three base64url parts.
- The callback listens only on loopback, with exact `state` matching and
  one-time use.
- PKCE with S256 is required.
- HTTPS goes to the provider without following redirects.
- A corrupt cache entry counts as no cached token.
- Store helpers get the token only on stdin and return it only on stdout.

The limits from the [Python README](../README.md#security-notes) apply as well:

- broad audience,
- a shared public client,
- a store that isolates users rather than applications,
- the sign-in URL in the browser's command line.

The differences above add to them.

## Tests

```bash
cd nodejs
npm test
```

The browser and the identity provider are faked; the callback server, the OS
secret store (under `plus4u-login-test-node-<pid>-<random>`) and the CLI child
process are real.

| Environment variable | Effect |
|---|---|
| `PLUS4U_TEST_EXPECT_STORE` | `windows`, `macos`, `secret-tool` or `none`: a different store fails the suite. |
| `PLUS4U_TEST_SKIP_NETWORK` | Skips the test that contacts `uuidentity.plus4u.net`. |
| `PLUS4U_TEST_PYTHON` | A Python executable. Runs the tests that check the shared cache against `plus4u_login.py`. On macOS they compare the bytes each tool stores in its own keychain item, because a read across tools waits for a keychain dialog. |
| `PLUS4U_TEST_KEYCHAIN_DIALOGS` | Any value, on macOS with `PLUS4U_TEST_PYTHON`: also runs the direct cross-tool reads. Answer each keychain dialog. |
