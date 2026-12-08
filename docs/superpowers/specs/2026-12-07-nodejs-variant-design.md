# Node.js variant of plus4u-login: design

Date: 2026-12-07. Status: draft for review (revision 2: no dependency, PowerShell
helper, cache shared with the Python tool).

## Goal

A Node.js port of `plus4u_login.py` 1.2.0. It signs the user in to Plus4U in the
browser and hands the token to the calling application, with:

- the same command line,
- the same exit codes,
- the same configuration,
- the same token cache as the Python tool,
- the same security properties.

A Node.js application can import it instead of starting a Python process.

Not a goal: publishing to the npm registry, or a portable Node.js runtime in the
repository.

## Decisions

| Topic | Decision | Reason |
|---|---|---|
| Location | `nodejs/` with its own `package.json`, `README.md`, `CHANGELOG.md` and `test/` | The Python tool stays a single file in the root; the two have separate release cycles. |
| Version | Its own semver line, starting at `1.0.0` | Independent of the Python version. |
| Runtime | Node.js 22.15 or newer | `tls.getCACertificates('system')` exists from 22.15. Node 20 is out of support. |
| Module format | ES module, one file `nodejs/plus4u-login.mjs`, no top-level `await` | Node 22.12+ can then also `require()` it. |
| Dependencies | **None.** Node.js standard library only; tests use `node:test` | Like the Python tool. |
| Secret store | Windows: a Windows PowerShell 5.1 helper. macOS: a JavaScript for Automation helper in `/usr/bin/osascript`. Linux: `secret-tool` | Node has no FFI. These are the stores the Python tool uses. |
| Cache | **Shared with the Python tool:** the same entries, format and Windows lock | One sign-in serves both tools. |

### Consequences of the shared cache

- Service `plus4u-login`, account `token`. Windows targets `plus4u-login/token`
  and `plus4u-login/token/1..64`.
- The same JSON (`version: 2`) and the same validation rules.
- On Windows, the same lock file `%LOCALAPPDATA%\plus4u-login\cache.lock`, locked on
  byte 0. The PowerShell helper's `FileStream.Lock(0, 1)` and Python's
  `msvcrt.locking` exclude each other (verified 2026-12-07).
- A change to the cache format, the chunk layout or the lock must be made in both
  tools in the same release. Both changelogs and READMEs say so.
- Tests check the interoperability: Node writes and Python reads, and the other
  way round (Windows and Linux; see Testing).

## Spike results (2026-12-07, Windows 11, Windows PowerShell 5.1, Defender on)

- Reading, writing and deleting a credential through the helper works. Python
  reads what the helper wrote and the other way round. The credential has Local
  Machine persistence.
- One helper run takes about 0.4–0.5 s. The first run after a change of the
  script took 1–2.4 s, because Defender asked its cloud service once.
- `Marshal.GetLastWin32Error()` called from PowerShell returns a stale code (2
  instead of 1168), because PowerShell calls other native functions in between.
  Two things fix it:
  - P/Invoke methods declared with `TypeBuilder.DefineMethod(..., PinvokeImpl)`
    plus a `DllImport` pseudo-attribute with `SetLastError = true`. The attribute
    is ignored on methods made by `DefinePInvokeMethod`.
  - Emitted IL wrappers that read the error right after the call.
- PowerShell variable names ignore case: `$m` overwrites `$M`.
- The script goes in `-Command` as one line without double quotes.
- With a transcript (`Start-Transcript`), the transcript holds the script text
  but not the token, neither plain nor in base64. The helper writes through
  `[Console]::Out`, which bypasses the host.
- Without any logging policy, PowerShell logs the helper script as a suspicious
  script block (event 4104, level Warning, in
  `Microsoft-Windows-PowerShell/Operational`) on every run. The script contains
  `DefineDynamicAssembly` and P/Invoke. The event never holds the token, and
  `Add-Type` or `DllImport` are logged the same way.
- Defender detected and blocked nothing.

## Interface

### Command line

```
node plus4u-login.mjs token [--force] [--no-cache] [--no-browser] [--timeout SECONDS]
node plus4u-login.mjs status
node plus4u-login.mjs logout
node plus4u-login.mjs --version
```

`package.json` also declares `"bin": {"plus4u-login-node": "plus4u-login.mjs"}`.

The following match the Python README:

- the options,
- the messages,
- the `status` JSON (`authenticated`, `uuIdentity`, `expiresAt`, `store`),
- the store names in it (`Windows Credential Manager`, `macOS Keychain`,
  `Secret Service (secret-tool)`),
- exit codes 0, 1, 2 and 130.

Differences:

- `--version` prints `plus4u-login-node <version>`.
- Hints that name Python name the Node command and `getToken()` instead.
- Argument parsing uses `util.parseArgs` in strict mode. An unknown option, a
  missing command or a `--timeout` that is not a positive integer prints usage to
  stderr and exits with 2.

### Library

```js
import { getToken, LoginError, VERSION } from "./plus4u-login.mjs";

const token = await getToken({ force: false, useCache: true, openBrowser: true, timeoutS: 300 });
```

- `getToken` returns a Promise of the token string and rejects with `LoginError`
  when no token can be obtained. There is no synchronous variant.
- Messages go to stderr, as in Python.
- `main(argv, deps)` is exported for the tests. `deps` defaults to the real
  values; a test can replace:
  - `login`: the sign-in,
  - `service`: the store service name,
  - `store`: the store itself, or `null` for none,
  - `httpJson`: the provider calls,
  - `ca`: the trusted certificates,
  - `browser`: the function that opens the sign-in URL.

  No environment variable changes any of them.

### Configuration

`PLUS4U_OIDC_URI`, `PLUS4U_OIDC_CLIENT_ID` and `PLUS4U_OIDC_CLIENT_SECRET`, with
the same defaults and the same fixed scope `openid https:// http://localhost`.

## Components

All in `nodejs/plus4u-login.mjs`, in this order, each mapping to a section of the
Python file.

### 1. Output

- `eprint(text)` writes with `fs.writeSync(2, ...)` and swallows every error. Node
  reopens a missing descriptor 0–2 on the null device at startup, so messages can
  never land on stdout.
- `printable(text, limit = 300)` drops control, format and separator characters
  other than the space.
- The token is written with `fs.writeSync(1, ...)` in a loop that handles partial
  writes and retries `EAGAIN`. `process.stdout` is never touched.

### 2. Stdout check

`token` refuses anything but a pipe or a socket, exit code 2. The check reads
`fs.fstatSync(1).mode & 0o170000` and accepts `0o010000` (FIFO) and `0o140000`
(socket). `Stats.isFIFO()` is not used because it returns `false` for a pipe on
Windows (verified 2026-12-07). A file and `NUL` report a regular file and are
refused. `fstat` failing (no stdout) is refused as well.

### 3. Secret store

```
openStore(service) -> { name, read(): string|null, write(value), delete() } | null
```

All store calls are synchronous (`child_process.spawnSync`). Every child gets the
secret only through stdin and returns it only through stdout, never in argv or
the environment. Each child has a timeout of 120 s, which leaves time to answer
an unlock prompt. A failure throws; the cache code turns it into a warning and
signs in instead, as in Python.

#### Windows: PowerShell helper

- **Executable:** `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` by
  absolute path (`C:\Windows` when `SystemRoot` is unset). It is never run
  through `PATH` or a shell. Arguments:
  `-NoProfile -NonInteractive -NoLogo -Command <script>`, with `windowsHide`.
- **Script:** a constant in the module, one line, no double quotes, no cmdlets.
  Only .NET types are used, so neither profile scripts nor modules from
  `PSModulePath` are loaded. A test asserts that the script contains no `"` and
  no line break.
- **Startup:**
  1. If `$ExecutionContext.SessionState.LanguageMode` is not `FullLanguage`, the
     script exits with 4. Node turns that into
     `PowerShell runs in Constrained Language Mode`.
  2. It defines `CredReadW`, `CredWriteW`, `CredDeleteW` and `CredFree` with
     `DefineMethod` and the `DllImport` pseudo-attribute (`SetLastError`,
     `CharSet.Unicode`, `ExactSpelling`).
  3. For the three `bool` functions it emits a `<name>Err` wrapper that returns 0
     or the error code read right after the call.
- **Protocol on stdin:**
  - The first line is the lock file path, as base64 of its UTF-16LE bytes, so
    that a profile path with non-ASCII characters survives the console code page.
  - Then one operation per line:
    - `R <target>`: read,
    - `W <target> <base64 of the UTF-16LE value>`: write,
    - `D <target>`: delete.
- **Protocol on stdout:** for each `R`, one line, `+<base64 of the blob>` or `-`
  when the credential does not exist (error 1168).
- **Lock:** it creates the lock directory and opens the file with
  `FileShare.ReadWrite`. `Lock(0, 1)` is retried every 50 ms for up to 15 s,
  otherwise it fails with `the credential cache is locked by another process`.
  All operations of one run happen under the lock, so one store call is one
  helper run and is atomic towards Python and other Node processes.
- **Writes:** a generic credential with `UserName` `token` and Local Machine
  persistence, as in Python. The blob buffer is zeroed and freed afterwards.
- **Exit codes:** 0 success; 1 failure with a one-line message on stderr (Win32
  error codes only, never data); 2 protocol error; 4 Constrained Language Mode.

The Node side (`WindowsStore`) keeps all logic that Python has, so it can be
unit-tested in JavaScript. The helper only reads, writes and deletes what it is
told.

- **Read:** one helper run reads `token` and `token/1..64`. The value is decoded
  strictly as UTF-16LE (invalid counts as missing). An index
  `{"chunks": N, "sha256": "..."}` (1 ≤ N ≤ 64) selects the parts. A missing part
  or a wrong digest gives `null`.
- **Write:**
  - A value up to 2560 bytes of UTF-16 goes into `token`.
  - A longer value is split into parts of at most 1200 UTF-16 code units, and a
    surrogate pair is never cut. The run writes `token/1..N`, then the index
    `{"chunks": N, "sha256": "<hex SHA-256 of the UTF-8 value>"}` exactly as
    Python's `json.dumps` writes it, then deletes every part above N.
- **Delete:** `token` and `token/1..64`.
- Without `LOCALAPPDATA` the store throws
  `LOCALAPPDATA is unavailable for the credential cache lock`, as in Python.

#### macOS: `/usr/bin/osascript`

- **Helper:** every operation runs
  `osascript -l JavaScript -e <script> <read|write|delete> <service> <account>`.
  The script (`KEYCHAIN_JXA`, JavaScript for Automation) calls `SecItemCopyMatching`,
  `SecItemUpdate`/`SecItemAdd` or `SecItemDelete` on the generic password and
  prints `status <OSStatus>`. The attribute keys are given by value (`class`,
  `genp`, `svce`, `acct`, `v_Data`, `r_Data`, `m_Limit`): the `kSec*`
  constants reach JXA as opaque references that `SecItem*` refuses with
  `errSecParam` (-50).
- **One program:** items the Node tool creates trust `/usr/bin/osascript`, and
  the Node tool reads them with the same program, so it never asks. Writing
  with one program and reading with another made the keychain ask on every
  read after a write, which CI showed for `osascript` writes and `security`
  reads.
- **Read:** `SecItemCopyMatching` with `r_Data` and `m_LimitOne`; the data
  comes back as `status 0 <base64>` and is decoded as UTF-8. -25300
  (`errSecItemNotFound`) is `null`; another status fails with
  `Keychain read failed (OSStatus N)`.
- **Write:** the UTF-8 bytes of the value on stdin. The script reads them into an
  `NSData` and calls `SecItemUpdate` (data only); on -25300 it calls
  `SecItemAdd`, and on -25299 (another process added it meanwhile)
  `SecItemUpdate` again. The value never becomes an argument, an environment
  variable or a file, so no length limit applies. The stored bytes are those of
  the Python tool (`SecKeychainAddGenericPassword` /
  `SecKeychainItemModifyAttributesAndData` with the UTF-8 value). A status
  other than 0 fails with `Keychain write failed (OSStatus N)`. As in the
  Python tool, the write is not read back: macOS has no cache lock, so a
  read-back could see a newer token that the Python tool wrote meanwhile, take
  it for a failed write and delete it; a read would also ask again for an item
  that the other tool wrote last unless the user chose "Always Allow".
- **Failed write:** the entry is deleted, so no older value (perhaps another
  identity's token) stays behind, and the error is reported. When the keychain
  refuses the delete too (locked, dialog denied), the message adds
  `the older entry could not be deleted (<delete error>)`. When the write timed
  out (120 s, most likely an unanswered dialog), no delete is tried, since it
  would wait as long, and the message adds `the older entry was not deleted`.
- **Delete:** `SecItemDelete`; -25300 is fine.
- The helper's stderr and unexpected output never go into a message; a helper
  that exits non-zero fails with `osascript keychain helper exited with N`.
- The service name must match `^[A-Za-z0-9._-]+$`.
- Without `/usr/bin/osascript`, there is no store and the tool warns
  `the OS secret store is not usable (osascript not found)`.
- **History:** version 1.0.0 used `/usr/bin/security`: `find-generic-password -w`,
  `delete-generic-password`, and writes through `security -i` with
  `add-generic-password -U ... -X <hex>` on stdin. `security -i` reads each
  line into a 4096-byte buffer and runs the rest as the next command, so values
  over about 2000 bytes had to be refused and were not cached. Items cached by
  1.0.0 trust `/usr/bin/security`, so the first read by 1.0.1 asks once.

#### Linux and other Unixes: `secret-tool`

As in Python: `lookup`, `store --label=plus4u-login token` with the secret on
stdin, `clear`, all with `service <service> account <account>`. Exit 1 with an
empty stderr means not found. `secret-tool` is looked up on `PATH`; without it
there is no store, and `getToken` warns
`no OS secret store found; the token is not cached. Install secret-tool to cache it.`

#### Store differences from Python, listed in the Node README

- Windows: every cache access starts a PowerShell process, about 0.5 s. Each run
  logs a Warning event 4104 with the helper script, but never the token. With
  AppLocker or WDAC (Constrained Language Mode) the Node tool has no cache.
- macOS: an item trusts the program that wrote it last: the Python binary for
  the Python tool, `/usr/bin/osascript` for the Node tool. A read by the other
  tool asks first, so with both tools in use the keychain can ask after each
  new sign-in. CI showed this for items created with access for any
  application, with open partition lists and with both programs trusted.

### 4. Cache

`readCache(store)` and `writeCache(store, token, expiry)` follow the same rules
as Python:

- the entry is `version: 2` for the current provider and client,
- the token is a JWT,
- it stays valid for more than 5 minutes.

Anything else counts as no cached token. `writeCache` writes compact JSON with
the keys in Python's order.

### 5. Token helpers

- The same JWT pattern `^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*$`.
- The payload is decoded as strict base64url and UTF-8 into a JSON object.
- `iso(date)` gives UTC with milliseconds and `Z`.

### 6. HTTPS

- `node:https` with `ca: [...tls.getCACertificates("system"), ...tls.getCACertificates("extra")]`
  and `agent: false`, so no pooled connection outlives a request.
- Only `https:` URLs. Redirects are never followed: a 3xx is `HTTP 3xx from <host>`.
- A 30 s timeout per request and at most 1 MiB of response body.
- Error responses report only the `error` code and the keys of `uuAppErrorMap`.
- Discovery checks the issuer, HTTPS endpoints and `S256` in
  `code_challenge_methods_supported`, all before the browser opens.

### 7. Loopback callback

- `http.createServer` on `127.0.0.1:0`, then `::1` on the same port.
  - `EADDRINUSE` or `EACCES` on `::1`: close and try another port, up to 10 times.
  - Any other error: IPv4 alone.
- `GET /` only. Exactly one `state`, compared with `crypto.timingSafeEqual`, and
  exactly one non-empty `code`. Only the first valid callback counts. The
  provider's `error`, `error_description` and `uuAppErrorMap` stop the sign-in
  with `Sign-in failed: <reason>`.
- The result is recorded before the reply. Replies carry `Cache-Control: no-store`
  and no `Server` header. Nothing is logged. Each connection gets 10 s.
- **Difference:** Node does not expose `SO_EXCLUSIVEADDRUSE`. PKCE and the `state`
  check keep a code taken by another process useless.

### 8. Browser

- Windows: `%SystemRoot%\System32\rundll32.exe url.dll,FileProtocolHandler <url>`
  by absolute path.
- macOS: `/usr/bin/open <url>`.
- Linux: `xdg-open <url>`, only with `DISPLAY` or `WAYLAND_DISPLAY`.
- `stdio: "ignore"`, `windowsHide`, `detached`, `unref()`. A spawn error prints
  `Browser launcher unavailable (<code>); open the sign-in URL above.` and the
  sign-in continues.

### 9. Sign-in

As Python `browser_login`:

1. Discovery.
2. A 128-bit `state` and a 64-byte PKCE verifier.
3. Start the callback, print the URL, open the browser.
4. Wait for the callback or `timeoutS`.
5. Exchange the code with the verifier.

The `id_token` is preferred, with the `access_token` as fallback. An `id_token`
must have a matching `iss`, an `aud` naming the client and a numeric `exp`. The
expiry is the earlier of `exp` and `expires_in`, one hour when neither is
present. A token with 5 minutes of lifetime or less is never returned or cached.

### 10. CLI and signals

- `main(argv, deps)` dispatches the commands.
- `LoginError` prints `Error: <message>` and exits with 1. Other errors print
  `Error: <name>: <printable message>` and exit with 1.
- `SIGINT` prints `Cancelled` and exits with 130.
- When `NODE_OPTIONS` is set, the CLI warns
  `Warning: NODE_OPTIONS is set; it can change how this tool runs.`

## Hardening that Node cannot match

- **No isolated mode.** Node always honours `NODE_OPTIONS` and
  `NODE_EXTRA_CA_CERTS`. Whoever controls the environment controls the process,
  as with `SystemRoot`, which locates PowerShell.

## Testing

`node --test "test/*.test.mjs"` in `nodejs/`, no Plus4U account needed. The suite
mirrors the Python suite:

- **Platform:** the expected store, the headless Linux check, the stdout check,
  messages without stderr.
- **Token helpers:** the JWT form, invalid payloads.
- **Store:** against the real OS store under `plus4u-login-test-node-<pid>-<random>`,
  cleaned up afterwards.
  - All OSes: round trip, large value, overwrite and delete.
  - Windows:
    - chunk creation and cleanup, a lost index on delete and overwrite,
    - characters outside the BMP, a tampered index, a corrupt UTF-16 entry,
      mixed parts, an index without a digest,
    - a writer waiting for a lock held by another process,
    - the helper script without double quotes or line breaks,
    - a lock path with non-ASCII characters.
  - macOS, with a fake `osascript`: a 100 kB value whole on stdin and never in
    argv, the base64 read and a missing item, a failed write deleting the
    entry and reporting a delete that fails too, a newer token of the other tool
    written meanwhile kept, a timed-out write not followed by a delete, a delete
    of a missing item, and helper output never reaching an error message. Against the real keychain: a 20 000-byte value.
- **Interoperability with Python** (when `PLUS4U_TEST_PYTHON` names a Python
  executable): a short and a chunk-sized token, written by Node and read by
  `plus4u_login.read_cache`, and the other way round. On macOS the keychain
  asks before one tool reads an item the other tool wrote last, and in CI
  nobody can answer: there each tool caches the token in its own item through
  the real keychain, reads it back with its own code, and the other tool parses
  the exact bytes (Python's `read_cache` over the bytes Node stored, Node's
  `readCache` over the bytes the Keychain API returns to Python). The direct
  cross-tool reads run on macOS only with `PLUS4U_TEST_KEYCHAIN_DIALOGS` set,
  when a person answers the dialogs.
- **Cache, getToken, CLI, callback, sign-in, HTTP, network:** as in revision 1:
  - a fake provider through `deps.httpJson`,
  - a fake browser that makes a real request to the real callback,
  - a test-only self-signed certificate in `test/fixtures/` for the HTTPS client,
  - the CLI as a real child process.

`PLUS4U_TEST_EXPECT_STORE` (`windows`, `macos`, `secret-tool`, `none`, as in the
Python suite) turns a missing or different store into a failure.
`PLUS4U_TEST_SKIP_NETWORK` skips the live discovery test.

### CI

A `node` job matrix in `.github/workflows/tests.yml`, actions pinned by commit:

| Job | OS | Node | Store | Python interop |
|---|---|---|---|---|
| Windows | windows-latest | 24 | windows | yes |
| Windows, minimum Node | windows-latest | 22.15.0 | windows | no |
| macOS | macos-latest | 24 | macos (temporary keychain) | yes, on the stored bytes: a direct cross-tool read would wait for a keychain dialog |
| Linux | ubuntu-latest | 24 | secret-tool (gnome-keyring under `dbus-run-session`) | yes |
| Linux, no store, minimum Node | ubuntu-22.04 | 22.15.0 | none | no |

`node --check plus4u-login.mjs` is the lint step. Only the Linux secret-tool job
contacts Plus4U.

## Documentation

- `nodejs/README.md`, structured like the root README. It lists every
  difference from the Python tool from this spec, including the shared cache.
- The root README gets a "Node.js variant" section, a Files row, and a note in
  "Token cache" that the Node tool shares it.
- `nodejs/CHANGELOG.md` starts with `1.0.0`. The root `CHANGELOG.md` gets an
  `Unreleased` note that the cache format and lock are now shared with the
  Node tool.

## Verification before release

On Windows, with a real Plus4U account:

1. Sign in with the Python tool.
2. `node plus4u-login.mjs token` piped into PowerShell returns the same token
   without opening the browser.
3. `node plus4u-login.mjs logout`.
4. The Python `status` reports no token.
