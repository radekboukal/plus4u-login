# plus4u-login

`plus4u_login.py` signs you in to Plus4U in the browser and hands the resulting
token to your application. It is a single file that uses only the Python standard
library, and it runs on Windows, macOS and Linux.

To avoid opening the browser on every call, the tool caches the token in the
operating system's secret store until it is about to expire.

Repository: [radekboukal/plus4u-login](https://github.com/radekboukal/plus4u-login) (private).
Tests run on Windows, macOS and Linux in
[GitHub Actions](https://github.com/radekboukal/plus4u-login/actions/workflows/tests.yml).

![Architecture](docs/architecture.svg)

## Requirements

| OS | Python | Secret store (for the cache) | Notes |
|---|---|---|---|
| Windows | The bundled portable Python in `.python/`, or any Python 3.8+ | Credential Manager (built in) | `python` on its own may start the Microsoft Store stub; use `.\.python\python.exe`. |
| macOS | `python3` 3.8+ | Keychain (built in) | With the python.org installer, run *Install Certificates.command* once, or HTTPS to Plus4U fails with a certificate error. |
| Linux | `python3` 3.8+ | Secret Service through `secret-tool` (`apt install libsecret-tools` or `dnf install libsecret`) | Needs a desktop session (D-Bus). Without `secret-tool` it still works, but signs in on every call. |

## Files

| Path | What it is |
|---|---|
| `plus4u_login.py` | The tool: one file, standard library only. |
| `nodejs/` | The Node.js variant, `plus4u-login.mjs`, with its own README, tests and changelog. It shares the token cache with `plus4u_login.py`. |
| `.python/` | A copy of the official Windows embeddable Python 3.14.10 package (Windows only). Nothing is installed, and nothing is added to PATH or the registry. It is listed in `.gitignore`; see [Recreating the portable Python](#recreating-the-portable-python-for-windows). |
| `docs/architecture.svg` | The architecture diagram as a static image. |
| `CHANGELOG.md` | What changed in each version. |
| `tests/` | The test suite (`unittest`, standard library only) and a helper that runs the CLI with a mocked sign-in. |
| `.github/workflows/tests.yml` | CI: runs the tests on Windows, macOS and Linux. |

## Node.js variant

[`nodejs/plus4u-login.mjs`](nodejs/README.md) does the same for Node.js 22.15 and
newer, without dependencies: the same commands, options and exit codes, plus
`await getToken()` for Node.js applications. It shares the token cache with this
tool, so one sign-in serves both. See [nodejs/README.md](nodejs/README.md).

## Using it from your application

### From any language: run it and read stdout

The tool writes the token to **stdout**, with no trailing newline. All messages,
including the sign-in URL, go to **stderr**, so the user sees them while your
application reads the token.

PowerShell (Windows):

```powershell
$token = & C:\path\to\plus4u-login\.python\python.exe -I C:\path\to\plus4u-login\plus4u_login.py token
```

bash or zsh (macOS, Linux):

```bash
TOKEN="$(python3 -I /path/to/plus4u_login.py token)"
```

Node.js: pipe stdout and inherit stderr, so the user sees the messages. On
Windows, use the path to `.python\python.exe` instead of `python3`.

```js
const { execFileSync } = require("node:child_process");
const token = execFileSync("python3", ["-I", "plus4u_login.py", "token"], {
  stdio: ["ignore", "pipe", "inherit"], encoding: "utf8",
});
```

`token` writes only to a pipe (or a socket, which Node.js uses on Unix). It
refuses a terminal or a file and exits with code 2, so the token never lands on
screen, in scrollback, in a terminal log or in a stray file.

Stdout holds nothing but the token. If the process has no stderr (for example
`2>&-`), the messages are dropped instead of going to stdout. Do not merge stderr
into stdout (`2>&1`): the messages would then end up in front of the token.

### From Python: import it

```python
from plus4u_login import get_token

token = get_token()   # from the cache, or signs in through the browser
```

```python
get_token(force=False, use_cache=True, open_browser=True, timeout_s=300) -> str
```

- It raises `plus4u_login.LoginError` when no token can be obtained.
- When it has to sign in, it opens the browser, writes messages to stderr and
  waits up to `timeout_s` seconds for the browser callback. Discovery, browser
  startup, token exchange and access to the OS secret store take additional time.
  GUI applications should call it off the UI thread.
- It also works in a process without stdout and stderr, such as `pythonw.exe`
  or a service. The messages are then lost, including the sign-in URL; they are
  never written to stdout instead.
- It returns only the token. For the identity and the expiry, run `status`.

### Using the token

Send it as a bearer token to Plus4U / uuApp endpoints:

```
Authorization: Bearer <token>
```

## Commands

```powershell
python -I plus4u_login.py token [--force] [--no-cache] [--no-browser] [--timeout SECONDS]
python -I plus4u_login.py status
python -I plus4u_login.py logout
python -I plus4u_login.py --version
```

`-I` runs Python in isolated mode. It ignores `PYTHON*` environment variables
and does not import modules from the current directory.

| Command / option | What it does |
|---|---|
| `token` | Writes a token that stays valid for at least 5 more minutes to stdout. It comes from the cache, or the tool signs in first. |
| `--force` | Signs in even if a valid token is cached. |
| `--no-cache` | Neither reads nor writes the secret store, so it always signs in. |
| `--no-browser` | Does not open the browser. Open the URL printed on stderr yourself. |
| `--timeout SECONDS` | Seconds to wait for the browser callback after launching the browser (default 300, must be positive). |
| `status` | Prints JSON with `authenticated`, `uuIdentity`, `expiresAt` and `store`. It never prints the token. |
| `logout` | Removes the cached token. Returns exit code 1 if the secret store is unavailable. The browser session stays active. |
| `--version` | Prints `plus4u-login <version>` to stdout. From Python, read `plus4u_login.__version__`. |

| Exit code | Meaning |
|---|---|
| 0 | Success. For `token`, stdout holds the token. For `status`, a usable token is cached. |
| 1 | Error, explained on stderr. For `status`, also "no usable token cached". |
| 2 | Invalid command-line usage, or `token` refused because stdout is not a pipe. |
| 130 | Cancelled with Ctrl+C. |

## Configuration

All settings are optional environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `PLUS4U_OIDC_URI` | `https://uuidentity.plus4u.net/uu-oidc-maing02/bb977a99f4cc4c37a2afce3fd599d0a7/oidc` | OIDC provider base URI, without `/.well-known/...`. |
| `PLUS4U_OIDC_CLIENT_ID` | uuApp devkit client | OIDC client ID. |
| `PLUS4U_OIDC_CLIENT_SECRET` | uuApp devkit client | OIDC client secret. |

The default client ID and secret belong to the public uuApp devkit client. They
come from the public npm package `uu_appg01_devkit-common`
(`src/scripts/oidc-client.js`), so they identify the client but protect nothing.
The scope is fixed to the devkit default, `openid https:// http://localhost`,
and cannot be configured.

The cached token remembers the provider URI and client ID it was issued for. After
you change either one, the old cached token is ignored and the tool signs in again.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `Refusing to write the token: stdout must be a pipe ...` | This is intended. Capture the output (`$token = & ...`, `TOKEN=$(...)`), or call `get_token()` from Python. To check the sign-in, use `status`. |
| `Python was not found; run without arguments to install from the Microsoft Store` | `python` resolved to the Microsoft Store stub because no Python is on PATH. Call `.\.python\python.exe` or use its full path. |
| `Browser login timed out` | The browser callback did not arrive within `--timeout` seconds. Run it again. |
| `Invalid OAuth state` in the browser | The callback did not come from the current sign-in attempt, for example from an old tab. Start again. |
| `Sign-in failed: ...` | The provider rejected the sign-in, or you cancelled it. The reason follows. |
| `HTTP 3xx from ...` | The provider answered with a redirect, which the tool refuses on purpose. Check `PLUS4U_OIDC_URI`. |
| `Cannot reach uuidentity.plus4u.net` / certificate errors | Network, proxy or certificate problem. On macOS with python.org Python, run *Install Certificates.command*. |
| `Warning: no OS secret store found` | The token is not cached. On Linux, `secret-tool` is missing: install it, or accept a sign-in on every call. On Windows and macOS, the warning below says why. |
| `OIDC metadata names another issuer than PLUS4U_OIDC_URI` | The provider's discovery document describes a different issuer. Set `PLUS4U_OIDC_URI` to the provider's exact issuer URI. |
| `The token was issued by another issuer ...` / `... for another client ...` | The `iss` or `aud` claim of the returned `id_token` does not match `PLUS4U_OIDC_URI` or `PLUS4U_OIDC_CLIENT_ID`. Check both settings. |
| `Warning: the OS secret store is not usable` | Windows or macOS could not load the secret store API. The tool continues without a cache. |
| `Warning: cannot read the token cache` | The secret store refused the read, for example a locked keyring or no D-Bus session on Linux. The tool signs in instead. |
| `Warning: the token was not cached` | The secret store refused the write. The token is still returned. |

## Security notes

**Protections built into this tool:**

- The token goes only to a pipe or to the calling Python code. It is never
  logged, written to a file, put in argv or in the environment, and `status`
  never shows it.
- The browser is started by a short-lived helper process with its stdin, stdout
  and stderr on the null device, so it can neither write into the token nor keep
  your application's pipes open. This also holds when the process was started
  without stdin or stderr.
- A token is accepted only as three base64url parts (`header.payload.signature`),
  so nothing with white space or control characters reaches your application.
- The callback listens only on loopback (IPv4 and IPv6, exclusive bind on
  Windows), with exact `state` matching, one-time use and no request logging.
- Sign-in requires PKCE with S256. An authorization code is then useless to anyone who intercepts it,
  because only this process holds the matching verifier.
- It talks to the identity provider over HTTPS only, with the system's
  certificate store, and does not follow redirects.
- A corrupt or tampered cache entry counts as "no cached token" instead of
  crashing.
- It has no third-party dependencies.

**Things this tool does not change:**

- **Broad audience.** The devkit scope makes the token acceptable to essentially
  any uuApp. Treat it like a password for its lifetime (about an hour).
- **Shared public client.** The client ID and secret are public, so they do not
  prove which program is signing in. Discovery must list `S256` in
  `code_challenge_methods_supported` before the tool opens a browser.
- **The secret store isolates users, not applications.** Other processes running
  as you can read the cached token: without a prompt on Windows and Linux; on
  macOS the keychain may ask first. Use `--no-cache` if that matters more than
  avoiding repeated browser sign-ins.
- **Shared computers.** The sign-in URL, with its `state` and PKCE challenge, is
  passed to the browser as a command-line argument, which other local users can
  read on Linux and macOS. During your sign-in, such a user could complete a
  sign-in of their own against your callback, and your application would then
  hold a token of *their* identity. Check the `Signed in as ...` line, or
  `status`, when you share the machine with people you do not trust.
- **Your application is responsible for the token once it has it.** Do not log
  it or pass it on the command line of other programs.

## Architecture

```mermaid
flowchart TB
    app["Your application<br/>reads stdout or calls get_token()"]
    browser["Browser<br/>Plus4U sign-in + MFA"]
    idp["Plus4U OIDC<br/>uuidentity.plus4u.net"]

    subgraph tool["plus4u_login.py (stdlib only)"]
        api["CLI and API<br/>token · status · logout · get_token()"]
        cache["Token cache<br/>per provider + client · valid ≥ 5 min"]
        oidc["OIDC client<br/>discovery · PKCE · code exchange"]
        cb["Loopback callback<br/>127.0.0.1 + ::1 · state check"]
    end

    subgraph stores["OS secret store"]
        win["Windows<br/>Credential Manager"]
        mac["macOS<br/>Keychain"]
        lin["Linux<br/>Secret Service (secret-tool)"]
    end

    app <--> api
    api --> cache
    api --> oidc
    oidc <-->|HTTPS| idp
    oidc -->|"opens authorization URL"| browser
    browser <-->|"sign-in + MFA"| idp
    browser -->|"redirect with code + state"| cb
    cb --> oidc
    cache -->|"one per OS"| stores
```

If the diagram does not render, see [docs/architecture.svg](docs/architecture.svg).

A `token` call goes through these steps:

```mermaid
sequenceDiagram
    participant A as Application
    participant T as plus4u_login.py
    participant S as OS secret store
    participant B as Browser
    participant P as Plus4U OIDC
    A->>T: run "token" (stdout = pipe)
    T->>S: read cached token
    alt cached token for this provider + client, valid ≥ 5 min
        S-->>T: token
    else no usable token (or --force)
        T->>P: GET .well-known/openid-configuration
        T->>T: start callback on 127.0.0.1 and ::1, port PORT
        T->>B: open authorization URL (client_id, redirect_uri, state, code_challenge)
        B->>P: user signs in (+ MFA)
        P-->>B: redirect to http://localhost:PORT with code + state
        B->>T: callback with code + state
        T-->>B: "Login successful" page
        T->>P: POST token endpoint (code, code_verifier, client credentials)
        P-->>T: id_token (or access_token), expires_in
        T->>S: store token, expiresAt, provider, client
    end
    T-->>A: token on stdout (messages on stderr)
```

## How it works

### Sign-in

This is the standard OpenID Connect authorization code flow with a loopback redirect.

1. **Discovery.** The tool loads `<PLUS4U_OIDC_URI>/.well-known/openid-configuration`
   to find the provider's authorization and token endpoints. It requires the
   document's `issuer` to equal `PLUS4U_OIDC_URI` and both endpoints to use
   HTTPS, and it does not follow 3xx redirects on any request.
2. **Callback server.** It starts a tiny HTTP server on a random free port, on both
   `127.0.0.1` and `::1`. The redirect URI is `http://localhost:<port>`, and a
   browser may resolve `localhost` to either address.
   - If `::1:<port>` is already taken by someone else, another port is used, on
     every OS. Only a machine without an IPv6 loopback gets IPv4 alone.
   - On Windows, both sockets are bound with `SO_EXCLUSIVEADDRUSE`, so no other
     process can bind the same port.
   - Starting the server does no reverse DNS lookup. Python's `HTTPServer` would
     otherwise call `socket.getfqdn()`, which stalled for 35–70 s on macOS CI
     runners and would delay the browser on networks with slow reverse DNS.
   - It accepts only `GET /`.
   - It requires exactly one `state` parameter equal to a fresh 128-bit random
     value, compared in constant time.
   - It requires exactly one non-empty `code`. Only the first valid callback counts.
   - It records the result before it answers the browser, so a browser that
     drops the connection early does not lose the sign-in.
   - It never logs a request, because the request line contains the authorization code.
   - It handles each connection in its own thread with a 10 s timeout, so an
     idle browser preconnect cannot block the real callback.
   - If the provider redirects back with `error`, `error_description` or
     `uuAppErrorMap`, the tool reports that reason and stops.
3. **Browser.** It prints the authorization URL to stderr and opens it in the
   default browser. A helper process does that: the tool runs its own Python
   interpreter (`sys.executable`) with the standard streams on the null device
   and waits up to 10 seconds for it. If the helper fails, the tool says so and
   you open the printed URL yourself. The
   parameters are appended correctly even if the provider's authorization
   endpoint already has a query. The URL
   carries a PKCE `code_challenge`: the SHA-256 hash of a fresh random
   `code_verifier` that never leaves this process until the token exchange. On
   Linux without `DISPLAY` or `WAYLAND_DISPLAY`, for example over SSH, it does not
   open a browser, and you open the printed URL yourself. You sign in on the
   Plus4U page, including any second factor. The tool never sees your password.
   It waits for the callback in short steps, so that Ctrl+C can cancel the sign-in
   promptly, also on Windows with an older Python.
4. **Token exchange.** It posts the code, with the PKCE `code_verifier`, to the token endpoint and uses `id_token`, or `access_token` if
   there is no `id_token`.
   - The token must have the form of a JWT: three base64url parts separated by
     dots. Anything else is refused.
   - It decodes the JWT payload to read `uuidentity` and `exp`. The signature is
     not verified, because the token comes straight from the provider's token
     endpoint over HTTPS.
   - An `id_token` must name `PLUS4U_OIDC_URI` in its `iss` claim and the client
     ID in its `aud` claim, or the sign-in fails. An `access_token` used as the
     fallback is not checked this way.
   - An ID token must include a numeric `exp`. The tool uses the earlier of that
     expiry and `expires_in` when both are available. An access token with neither
     value gets a one-hour default. A fresh token must also pass the five-minute
     remaining-lifetime check before it is returned.
   - If the provider returns an error, only its error codes are printed, never
     the response body.

### Token cache

The cached value is
`{"version": 2, "token": "<JWT>", "expiresAt": "<ISO 8601 UTC>", "provider": "<OIDC URI>", "client": "<client ID>"}`,
stored under service `plus4u-login`, account `token`.

The first call after upgrading signs in again. Older entries lack a record that
the mandatory PKCE and ID token expiry checks were applied.

The Node.js variant in `nodejs/` reads and writes the same entry, in the same
format and, on Windows, under the same lock. A change to the format, the chunk
layout or the lock must be made in both tools in the same release. On macOS the
keychain asks when one tool reads an item that the other tool wrote last.

A current-format cached token is used only if all three hold:
- it was cached for the current provider and client;
- it is a JWT;
- it stays valid for at least 5 more minutes.

Otherwise the tool signs in again and overwrites it.

| OS | Secret store | How the tool talks to it |
|---|---|---|
| Windows | Credential Manager, generic credential `plus4u-login/token`, encrypted with DPAPI for your user, kept on this computer (does not roam) | Win32 `CredReadW` / `CredWriteW` / `CredDeleteW` via `ctypes`. A credential holds at most 2560 bytes, so a longer value is split into `plus4u-login/token/1..N` (at most 64 parts), and the main entry then holds `{"chunks": N, "sha256": "<digest of the value>"}`. An empty lock file in the user’s local application data serializes reads, writes and deletes across processes. The digest detects incomplete writes. |
| macOS | Login keychain, generic password (service `plus4u-login`, account `token`) | `Security.framework` via `ctypes` (`SecKeychainFindGenericPassword`, `SecKeychainAddGenericPassword` and related functions). Writes and deletes look the item up without decrypting it, so they do not trigger a keychain prompt. |
| Linux | Secret Service (GNOME Keyring, KWallet) | The `secret-tool` command from libsecret. The secret travels only over stdin/stdout, never in command-line arguments. Each call times out after 120 s, which leaves time to answer an unlock prompt. `secret-tool store` keeps at most 8192 bytes of its input and still reports success, so a longer value is not stored: the write fails with a warning and the older entry is deleted. A cache entry today is about 2 KB. |
| Linux without `secret-tool` | none | No cache, with a warning on stderr. Every call signs in. |

On Windows, reads, writes and deletes of the cache are serialized between
processes by a lock on the empty file `%LOCALAPPDATA%\plus4u-login\cache.lock`.
The token is never written there. Without `LOCALAPPDATA` the cache is not used.

To remove the cached token, run `python -I plus4u_login.py logout`. On Windows,
it also removes every chunk entry, even when the main entry is damaged or
missing. To inspect the cache by hand:

- **Windows:** `cmdkey /list | findstr plus4u-login`, or *Control Panel →
  Credential Manager → Windows Credentials*.
- **macOS:** the *Keychain Access* app, search for `plus4u-login`.
- **Linux:** `secret-tool lookup service plus4u-login account token | head -c 40`.

## Tests

The suite needs no Plus4U account: the browser and the identity provider are
faked, and everything else is real.

- The sign-in tests run the whole flow. A fake browser sends a real HTTP request
  to the real callback server, and only the calls to the provider are replaced.
- The OS secret store is used under a unique test service name
  (`plus4u-login-test-<pid>`) and cleaned up afterwards.
- The CLI runs as a real child process with a real pipe.
- The callback server listens on real loopback sockets.
- One test contacts the public Plus4U discovery endpoint.

Run it from the repository root:

```powershell
.\.python\python.exe -I -m unittest discover -s tests -v
```

```bash
python3 -I -m unittest discover -s tests -v
```

| Environment variable | Effect |
|---|---|
| `PLUS4U_TEST_EXPECT_STORE` | `windows`, `macos`, `secret-tool` or `none`. The suite fails, instead of skipping, if a different secret store is found. CI sets it. |
| `PLUS4U_TEST_SKIP_NETWORK` | Skips the test that contacts `uuidentity.plus4u.net`. CI sets it in every job but one. |

| Area | What is tested |
|---|---|
| Secret store | Roundtrip, large values, overwrite, delete. On Windows also chunking and cleanup, a tampered chunk index, a lost index, parts that do not belong to the index, a corrupt entry and characters that take two UTF-16 units. |
| Cache | Reuse, provider and client binding, the 5-minute rule, corrupt, tampered or deeply nested entries, the shape of a token, and a store that refuses to read and write. |
| Sign-in | The authorization request, an authorization endpoint that already has a query, waiting in short steps, PKCE with S256 and a fresh verifier each time, rejection of providers without advertised S256 support, the code exchange, the expiry rule, provider errors, the timeout, unusable token responses, non-HTTPS metadata, metadata of another issuer, a token of another issuer or for another client, control characters in the identity. |
| CLI | Token to a pipe, a file refused, a cached second call, `status`, `logout`, a fake browser that prints junk and stays open, a process without stdout and stderr, and one where only stdin, stdout or stderr is missing. |
| Linux `secret-tool` | Secret only on stdin, not found, D-Bus failure, timeout, a value over 8192 bytes. The command is mocked, so this runs on every OS. |
| Callback server | No reverse DNS lookup on startup, port takeover on IPv4 and IPv6, another port when `::1` is taken, IPv4 alone, bad state, path and code, an idle preconnect, replay, provider errors, a browser that hangs up before the reply, no Python version in the reply. |
| HTTP | Redirects refused, connection errors, HTTP errors, responses that are not a JSON object, HTTPS only, error summaries, Plus4U discovery. |

### Continuous integration

[`.github/workflows/tests.yml`](.github/workflows/tests.yml) runs on GitHub
Actions for every pull request and every push to `main`. A lint job checks the
code with `ruff`, and five jobs run the suite:

| Job | Runner | Secret store under test |
|---|---|---|
| Windows, Credential Manager | `windows-latest`, Python 3.14 | Credential Manager |
| Windows, Credential Manager, Python 3.8 | `windows-latest`, Python 3.8 | Credential Manager, on the minimum Python version |
| macOS, Keychain | `macos-latest`, Python 3.13 | A temporary, unlocked keychain set as the default, so no dialog can block |
| Linux, Secret Service | `ubuntu-latest`, Python 3.13 | `gnome-keyring` in a `dbus-run-session`, unlocked from stdin |
| Linux, no secret store, Python 3.8 | `ubuntu-22.04`, Python 3.8 | None: checks the no-cache fallback and the minimum Python version |

Only the Linux Secret Service job contacts `uuidentity.plus4u.net`. The actions
are pinned to commit hashes.

What CI cannot cover is a real sign-in, which needs a person and MFA. Check that
by hand once per OS: `token` through a pipe, a second call without a browser,
`status`, `logout`, `--no-browser` over SSH on Linux, and the keychain prompt on macOS.

## Platform status

All CI test jobs pass on `main`. The whole suite runs in well under a minute on every OS.
On each OS, the secret store tests run against the real store, not a mock.

| OS | Automated tests | Real sign-in with a Plus4U account |
|---|---|---|
| Windows | Pass in CI and locally (Credential Manager) | Verified with version 1.2.0: browser sign-in with PKCE, token returned through a pipe and cached, second call served from the cache |
| macOS | Pass in CI (Keychain, temporary keychain) | Not run yet |
| Linux | Pass in CI: Secret Service via gnome-keyring, and no store on Python 3.8 | Not run yet |

## Known limitations

- **No refresh.** A token lives about an hour. After that, the next call opens the
  browser again.
- **Concurrent sign-ins.** Two calls that start at the same time, with no
  usable token cached, each open the browser. Run one call and let the others
  wait for it.
- **macOS keychain prompt.** After a Python upgrade, or when another interpreter
  is used, macOS asks whether to allow access to the cached item. The call waits
  until you answer.
- **Linux without a desktop session.** No browser opens and, without D-Bus, there
  is no cache, so every call needs a manual sign-in through the printed URL.

## Recreating the portable Python for Windows

`.python/` holds the official Windows embeddable package. To recreate it:

1. Download `python-3.14.10-embed-amd64.zip` from
   `https://www.python.org/ftp/python/3.14.10/`.
2. Compare its SHA256 with the checksum on the python.org release page. For
   3.14.10 it is `90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159`.
3. Extract it into `.python/`.
4. Optionally check the signature:
   `Get-AuthenticodeSignature .\.python\python.exe` should report `Valid`,
   signed by Python Software Foundation.
