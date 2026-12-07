# Node.js variant of plus4u-login Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `nodejs/plus4u-login.mjs`, a Node.js port of `plus4u_login.py` 1.2.0. It
has the same CLI, exit codes and configuration, shares the token cache with the
Python tool, and offers a `getToken()` library API.

**Architecture:** One ES module file without dependencies, organised in the same
sections as the Python file:

- output and token helpers,
- secret store,
- cache,
- HTTPS,
- loopback callback,
- browser and sign-in,
- public API and CLI.

The secret store reuses the Python tool's entries:

- Windows through a Windows PowerShell 5.1 helper (P/Invoke via Reflection.Emit),
- macOS through `/usr/bin/security`,
- Linux through `secret-tool`.

Tests use `node:test` and run the real callback server, the real OS store and
the real CLI as a child process; only the identity provider and the browser are
faked.

**Tech Stack:** Node.js ≥ 22.15 (ESM, `node:test`, `node:https`, `node:http`,
`node:child_process`, `util.parseArgs`), Windows PowerShell 5.1, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-07-nodejs-variant-design.md` (revision 2)

## Global Constraints

- Everything new lives in `nodejs/`. The Python code (`plus4u_login.py`, `tests/`) is not modified; only its README and CHANGELOG get notes.
- Node.js `>=22.15.0`. `package.json` `engines` says so; CI tests 22.15.0 and 24.
- No dependencies at all, also none for development. There is no `package-lock.json` and no `node_modules`.
- The cache is shared with the Python tool: service `plus4u-login`, account `token`. Windows targets are `plus4u-login/token` and `plus4u-login/token/1..64`.
- On Windows the lock file is `%LOCALAPPDATA%\plus4u-login\cache.lock`, locked on byte 0 with `FileStream.Lock(0, 1)` (compatible with Python's `msvcrt.locking`): wait up to 15 s.
- Cache JSON is ASCII-only like Python's `json.dumps`: `{"version":2,"token":"<JWT>","expiresAt":"<ISO UTC>","provider":"<OIDC URI>","client":"<client ID>"}`.
- The Windows chunk index is exactly `{"chunks": N, "sha256": "<hex>"}`, as Python writes it.
- Store names in `status`: `Windows Credential Manager`, `macOS Keychain`, `Secret Service (secret-tool)`.
- PowerShell runs as `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -NoLogo -Command <script>`. The script is one line, has no double quotes and calls no cmdlet.
- A secret goes to a child process only through stdin and comes back only through stdout, never in argv or the environment. Store children time out after 120 s.
- `--version` prints `plus4u-login-node <version>`; the first version is `1.0.0`.
- Exit codes: 0 success, 1 error, 2 usage or stdout not a pipe, 130 Ctrl+C.
- The token goes only to a pipe or socket on stdout, or to the caller of `getToken()`. It never appears in messages, argv, environment or files.
- Messages go only to stderr (`fs.writeSync(2, ...)`), and write errors there are ignored.
- No environment variable changes the store service name; tests inject it through `deps` or constructor arguments.
- Code comments, docs and commit messages are in English, like the rest of the repository.
- Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## File Structure

| Path | Responsibility |
|---|---|
| `nodejs/package.json` | Package metadata, `engines`, `bin`, scripts. No dependencies. |
| `nodejs/plus4u-login.mjs` | The tool and library. Grows section by section through Tasks 1–7. |
| `nodejs/test/helpers.mjs` | Shared test helpers: JWT builder, child-process runner, HTTP GET, memory store, test service names. |
| `nodejs/test/driver.mjs` | Runs `runCli()` in a child process with a fake sign-in. |
| `nodejs/test/fixtures/cert.pem`, `key.pem` | Test-only self-signed certificate for `127.0.0.1`. |
| `nodejs/test/basics.test.mjs` | Output, stdout check, token helpers. |
| `nodejs/test/store.test.mjs` | Real OS store, Windows helper, chunks and lock, fake `security` and `secret-tool`. |
| `nodejs/test/cache.test.mjs` | Cache rules, ASCII JSON, interoperability with the Python tool. |
| `nodejs/test/http.test.mjs` | HTTPS client, discovery, live discovery test. |
| `nodejs/test/callback.test.mjs` | Loopback callback server. |
| `nodejs/test/signin.test.mjs` | Browser command, sign-in flow. |
| `nodejs/test/cli.test.mjs` | `getToken()`, argument parsing, CLI in a child process. |
| `nodejs/README.md`, `nodejs/CHANGELOG.md` | User documentation and changelog. |
| `README.md`, `CHANGELOG.md` | Get a "Node.js variant" section, a Files row and notes about the shared cache. |
| `.github/workflows/tests.yml` | Gets the `node` job matrix. |

All commands below run from `nodejs/` unless they say otherwise.

---

### Task 0: Branch and commit the design

**Files:**
- Commit: `docs/superpowers/specs/2026-12-07-nodejs-variant-design.md`, `docs/superpowers/plans/2026-12-07-nodejs-variant.md`

- [ ] **Step 1: Create the branch from an up-to-date main** (run from the repository root)

```bash
git switch main && git pull --ff-only && git switch -c feature/nodejs-variant
```

- [ ] **Step 2: Commit the spec and the plan**

```bash
git add docs/superpowers/specs/2026-12-07-nodejs-variant-design.md docs/superpowers/plans/2026-12-07-nodejs-variant.md
git commit -m "Add the design and plan for the Node.js variant

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 1: Package scaffold, output and token helpers

**Files:**
- Create: `nodejs/package.json`, `nodejs/plus4u-login.mjs`, `nodejs/test/helpers.mjs`, `nodejs/test/basics.test.mjs`

**Interfaces:**
- Produces (exported from `plus4u-login.mjs`):
  - `VERSION: string` = `"1.0.0"`
  - `CONFIG: { uri, clientId, clientSecret, scope }` (frozen)
  - `SERVICE = "plus4u-login"` (shared with the Python tool), `ACCOUNT = "token"`, `TOKEN_BUFFER_MS = 300000`
  - `class LoginError extends Error`
  - `eprint(text: string): void`
  - `errorText(err: unknown): string`
  - `printable(text: string, limit = 300): string`
  - `jsonDict(raw: string | Buffer | null | undefined): object | null`
  - `iso(value: Date | number): string`
  - `jwtClaims(token: string): object` (throws `LoginError`)
  - `stdoutIsPipe(fd = 1): boolean`
  - `sleepSync(ms: number): void`
  - `writeAllSync(fd: number, text: string): void`
- Produces (from `test/helpers.mjs`): `ROOT`, `REPO_ROOT`, `MODULE_URL`, `DRIVER`, `makeJwt(claims, header?)`, `testService()`, `run(file, args, opts?) -> Promise<{code, stdout, stderr}>`, `runNode(nodeArgs, opts?)`, `httpGet(host, port, pathAndQuery) -> Promise<{status, headers, body}>`, `memoryStore(value?)`

- [ ] **Step 1: Create `nodejs/package.json`**

```json
{
  "name": "plus4u-login-node",
  "version": "1.0.0",
  "private": true,
  "description": "Interactive Plus4U login that hands a token to your application (Node.js variant).",
  "type": "module",
  "main": "plus4u-login.mjs",
  "exports": "./plus4u-login.mjs",
  "bin": {
    "plus4u-login-node": "plus4u-login.mjs"
  },
  "engines": {
    "node": ">=22.15.0"
  },
  "scripts": {
    "test": "node --test \"test/*.test.mjs\"",
    "lint": "node --check plus4u-login.mjs"
  }
}
```

- [ ] **Step 2: Write `nodejs/test/helpers.mjs`**

```js
import { Buffer } from "node:buffer";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
export const REPO_ROOT = path.dirname(ROOT); // where plus4u_login.py lives
export const MODULE_URL = pathToFileURL(path.join(ROOT, "plus4u-login.mjs")).href;
export const DRIVER = path.join(ROOT, "test", "driver.mjs");

export function b64url(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export function makeJwt(claims, header = { alg: "none" }) {
  return `${b64url(header)}.${b64url(claims)}.sig`;
}

/** A store service name of its own per test file; never the real "plus4u-login". */
export function testService() {
  return `plus4u-login-test-node-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
}

/** Runs node with the given arguments. */
export function runNode(nodeArgs, opts) {
  return run(process.execPath, nodeArgs, opts);
}

/** Runs a program. Resolves when the process has exited AND every pipe it held is
 *  closed, so a grandchild holding a pipe shows up as a timeout. */
export function run(file, args, { stdio = ["ignore", "pipe", "pipe"], env = {}, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { stdio, env: { ...process.env, ...env } });
    const out = [];
    const err = [];
    child.stdout?.on("data", (chunk) => out.push(chunk));
    child.stderr?.on("data", (chunk) => err.push(chunk));
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`timed out: ${path.basename(file)} ${args.join(" ")}`));
    }, timeoutMs);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") });
    });
  });
}

export function httpGet(host, port, pathAndQuery) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: pathAndQuery, method: "GET", agent: false }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

export function memoryStore(value = null) {
  return {
    name: "memory",
    value,
    read() { return this.value; },
    write(next) { this.value = next; },
    delete() { this.value = null; },
  };
}
```

- [ ] **Step 3: Write the failing tests `nodejs/test/basics.test.mjs`**

```js
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  CONFIG, LoginError, VERSION, iso, jsonDict, jwtClaims, printable, stdoutIsPipe,
} from "../plus4u-login.mjs";
import { MODULE_URL, b64url, makeJwt, runNode } from "./helpers.mjs";

test("version and defaults", () => {
  assert.equal(VERSION, "1.0.0");
  assert.equal(CONFIG.scope, "openid https:// http://localhost");
  assert.ok(!CONFIG.uri.endsWith("/"));
  assert.ok(Object.isFrozen(CONFIG));
});

test("printable drops control and format characters and limits the length", () => {
  assert.equal(printable("a\u0000b\nc\u202ed e"), "abcd e");
  assert.equal(printable("x".repeat(500)).length, 300);
  assert.equal(printable("😀".repeat(3), 2), "😀😀");
});

test("jsonDict accepts only JSON objects", () => {
  assert.deepEqual(jsonDict('{"a":1}'), { a: 1 });
  assert.equal(jsonDict("[1]"), null);
  assert.equal(jsonDict("null"), null);
  assert.equal(jsonDict(""), null);
  assert.equal(jsonDict(null), null);
  assert.equal(jsonDict("not json"), null);
  assert.equal(jsonDict(Buffer.from([0xff, 0xfe])), null);
  assert.equal(jsonDict("[".repeat(100000) + "]".repeat(100000)), null);
});

test("iso gives UTC with milliseconds and Z", () => {
  assert.equal(iso(Date.UTC(2026, 11, 7, 10, 0, 0, 5)), "2026-12-07T10:00:00.005Z");
});

test("jwtClaims reads the payload of a well-formed token", () => {
  assert.deepEqual(jwtClaims(makeJwt({ uuidentity: "1-2345-1" })), { uuidentity: "1-2345-1" });
  assert.deepEqual(jwtClaims(`${b64url({})}.${b64url({ a: 1 })}.`), { a: 1 });
});

test("a token must consist of three base64url parts", () => {
  const good = makeJwt({ a: 1 });
  for (const bad of [
    "", "abc", "a.b", `${good}.x`, `${good}\n`, ` ${good}`, good.replace(".", ". "),
    `${good}\u0000`, "a+b.c.d", "a.b/c.d", `${b64url({})}.e30=.sig`,
  ]) {
    assert.throws(() => jwtClaims(bad), LoginError, JSON.stringify(bad));
  }
});

test("a payload that is not a JSON object is rejected", () => {
  assert.throws(() => jwtClaims(`${b64url({})}.${Buffer.from("[1]").toString("base64url")}.s`), LoginError);
  assert.throws(() => jwtClaims(`${b64url({})}.${Buffer.from([0xff]).toString("base64url")}.s`), LoginError);
  assert.throws(() => jwtClaims(`${b64url({})}.abcde.s`), LoginError); // length % 4 == 1
});

const PROBE = `import { stdoutIsPipe } from ${JSON.stringify(MODULE_URL)}; process.stderr.write(String(stdoutIsPipe()));`;

test("stdout check accepts a pipe", async () => {
  const result = await runNode(["--input-type=module", "-e", PROBE]);
  assert.equal(result.stderr, "true");
});

test("stdout check refuses a file and a missing stdout", async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "p4u-")), "out.txt");
  const fd = fs.openSync(file, "w");
  try {
    const toFile = await runNode(["--input-type=module", "-e", PROBE], { stdio: ["ignore", fd, "pipe"] });
    assert.equal(toFile.stderr, "false");
  } finally {
    fs.closeSync(fd);
  }
  const none = await runNode(["--input-type=module", "-e", PROBE], { stdio: ["ignore", "ignore", "pipe"] });
  assert.equal(none.stderr, "false");
});

test("stdoutIsPipe is false for a descriptor that does not exist", () => {
  assert.equal(stdoutIsPipe(987654), false);
});
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `node --test test/basics.test.mjs`
Expected: FAIL, `Cannot find module '...plus4u-login.mjs'`.

- [ ] **Step 5: Create `nodejs/plus4u-login.mjs` with the header and helpers**

```js
#!/usr/bin/env node
/**
 * plus4u-login.mjs - interactive Plus4U login that hands a token to your application.
 *
 * Node.js port of plus4u_login.py. Node.js standard library only. Works on Windows, macOS
 * and Linux.
 *
 *     # any language: run it and read the token from stdout (messages go to stderr)
 *     node plus4u-login.mjs token
 *
 *     // Node.js: import it and keep the token in memory
 *     import { getToken } from "./plus4u-login.mjs";
 *     const token = await getToken();
 *
 * A valid token is cached in the operating system's secret store, in the same entry that
 * plus4u_login.py uses, so the browser opens only when neither tool has a token valid for
 * at least 5 more minutes. The token is written only to a pipe and never logged.
 */
import { Buffer } from "node:buffer";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const VERSION = "1.0.0";

// --------------------------------------------------------------------------------------
// Configuration
// --------------------------------------------------------------------------------------

// Public OIDC client of the uuApp devkit, as shipped in the public npm package
// uu_appg01_devkit-common (src/scripts/oidc-client.js). Override through the environment.
export const CONFIG = Object.freeze({
  uri: (process.env.PLUS4U_OIDC_URI
    ?? "https://uuidentity.plus4u.net/uu-oidc-maing02/bb977a99f4cc4c37a2afce3fd599d0a7/oidc").replace(/\/+$/, ""),
  clientId: process.env.PLUS4U_OIDC_CLIENT_ID ?? "F64b643R05xQ62696875W1j2",
  clientSecret: process.env.PLUS4U_OIDC_CLIENT_SECRET
    ?? "2u1q5KU2Z0Bs5SErmYVwM053+zyKDxT7QLU2Q7Rr7nn5t5%Bt80px8mf3$s16FdK",
  scope: "openid https:// http://localhost", // the devkit default scope
});

export const SERVICE = "plus4u-login"; // shared with plus4u_login.py
export const ACCOUNT = "token";
export const TOKEN_BUFFER_MS = 5 * 60 * 1000; // a cached token must stay valid at least this long
const DEFAULT_TOKEN_EXPIRY_MS = 60 * 60 * 1000;
const HTTP_TIMEOUT_MS = 30 * 1000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const CALLBACK_CONNECTION_TIMEOUT_MS = 10 * 1000;

export class LoginError extends Error {
  constructor(message) {
    super(message);
    this.name = "LoginError";
  }
}

// --------------------------------------------------------------------------------------
// Output: messages to stderr or nowhere, the token only through writeAllSync(1, ...)
// --------------------------------------------------------------------------------------

/** Node reopens a missing descriptor 0-2 on the null device at startup, so fd 2 is
 *  never stdout. A stderr whose reader went away must not stop the sign-in. */
export function eprint(text) {
  try {
    fs.writeSync(2, `${text}\n`);
  } catch {
    // dropped on purpose
  }
}

const UNPRINTABLE = /^[\p{C}\p{Z}]$/u;

export function printable(text, limit = 300) {
  return Array.from(String(text)).filter((c) => c === " " || !UNPRINTABLE.test(c)).slice(0, limit).join("");
}

export function errorText(err) {
  return printable(err instanceof Error ? err.message : String(err));
}

export function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Writes all of text, also to a non-blocking pipe. process.stdout is never touched. */
export function writeAllSync(fd, text) {
  const data = Buffer.from(text, "utf8");
  let offset = 0;
  while (offset < data.length) {
    try {
      offset += fs.writeSync(fd, data, offset);
    } catch (err) {
      if (err.code !== "EAGAIN") throw err;
      sleepSync(5);
    }
  }
}

/** True for a pipe or a socket (Node.js uses sockets for child stdio on Unix).
 *  Stats.isFIFO() is false for a pipe on Windows, so the mode bits are read directly. */
export function stdoutIsPipe(fd = 1) {
  let mode;
  try {
    mode = fs.fstatSync(fd).mode;
  } catch {
    return false;
  }
  const type = mode & 0o170000;
  return type === 0o010000 || type === 0o140000;
}

// --------------------------------------------------------------------------------------
// Token helpers
// --------------------------------------------------------------------------------------

const UTF8 = new TextDecoder("utf-8", { fatal: true });

export function jsonDict(raw) {
  if (raw === null || raw === undefined) return null;
  let value;
  try {
    value = JSON.parse(Buffer.isBuffer(raw) ? UTF8.decode(raw) : String(raw));
  } catch {
    return null;
  }
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null;
}

export function iso(value) {
  return new Date(Number(value)).toISOString();
}

// header.payload.signature in base64url without padding (RFC 7515); the signature may be empty.
// Nothing else may reach the caller's pipe: no white space, no control characters.
const JWT = /^[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*$/;

export function jwtClaims(token) {
  const match = typeof token === "string" ? JWT.exec(token) : null;
  // A base64url string of length 4n+1 cannot be decoded; Buffer would silently drop the rest.
  const claims = match && match[1].length % 4 !== 1 ? jsonDict(Buffer.from(match[1], "base64url")) : null;
  if (!claims) throw new LoginError("The token is not a valid JWT");
  return claims;
}
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `node --test test/basics.test.mjs`
Expected: PASS, all 10 tests.

- [ ] **Step 7: Commit** (from the repository root)

```bash
git add nodejs/package.json nodejs/plus4u-login.mjs nodejs/test/helpers.mjs nodejs/test/basics.test.mjs
git commit -m "Node.js variant: package scaffold, output and token helpers

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: Secret store (PowerShell helper, `security`, `secret-tool`)

**Files:**
- Modify: `nodejs/plus4u-login.mjs` (append after the token helpers)
- Create: `nodejs/test/store.test.mjs`

**Interfaces:**
- Consumes: `ACCOUNT`, `SERVICE`, `eprint`, `errorText`, `jsonDict`, `printable` (Task 1).
- Produces:
  - `POWERSHELL_HELPER: string` (the one-line script)
  - `runCredentialHelper(lockPath: string, ops: string[]): (Buffer | null)[]`. `ops` are `"R <target>"`, `"W <target> <base64>"` and `"D <target>"`; the result has one entry per `R`, `null` when the credential does not exist.
  - `class WindowsStore { constructor(service, lockPath?); name; target(part?): string; read(); write(value); delete(); static split(value): string[]; static digest(value): string; static index(count, value): string; static LIMIT_BYTES = 2560; static CHUNK_UNITS = 1200; static MAX_CHUNKS = 64 }`
  - `class MacKeychainStore { constructor(service, exe = "/usr/bin/security"); name; read(); write(value); delete() }`
  - `class SecretToolStore { constructor(service, exe); name; read(); write(value); delete() }`
  - `findOnPath(name: string, env = process.env): string | null`
  - `usesSecretTool(): boolean`
  - `openStore(service = SERVICE): Store | null`, where `Store = { name: string, read(): string|null, write(value: string): void, delete(): void }`

**Background for the implementer** (from the spike, see the spec):
- In PowerShell, `Marshal.GetLastWin32Error()` called after a P/Invoke returns a stale code. The helper therefore emits IL wrappers `CredReadWErr`, `CredWriteWErr` and `CredDeleteWErr` that return the error code read right after the call.
- The `SetLastError` flag only takes effect on methods made with `TypeBuilder.DefineMethod(..., PinvokeImpl)` plus a `DllImport` custom attribute. `DefinePInvokeMethod` ignores it.
- PowerShell variable names ignore case. Do not reuse a name in another case (`$m`/`$M`).
- The script goes in `-Command` as one line without double quotes. Keep every statement terminated by `;` or a closing brace.

- [ ] **Step 1: Write the failing tests `nodejs/test/store.test.mjs`**

```js
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import {
  MacKeychainStore, POWERSHELL_HELPER, SecretToolStore, WindowsStore, findOnPath, openStore, runCredentialHelper,
} from "../plus4u-login.mjs";
import { testService } from "./helpers.mjs";

const EXPECTED = process.env.PLUS4U_TEST_EXPECT_STORE;
const NAMES = {
  windows: "Windows Credential Manager",
  macos: "macOS Keychain",
  "secret-tool": "Secret Service (secret-tool)",
};
const SERVICE = testService();
const store = openStore(SERVICE);
const skipStore = !store && !EXPECTED ? "no OS secret store on this machine" : false;
const isWindows = process.platform === "win32";

after(() => {
  try { store?.delete(); } catch { /* best effort */ }
});

test("the expected store is found", { skip: !EXPECTED && "PLUS4U_TEST_EXPECT_STORE not set" }, () => {
  if (EXPECTED === "none") assert.equal(store, null);
  else assert.equal(store?.name, NAMES[EXPECTED]);
});

describe("store", { skip: skipStore || (EXPECTED === "none" && "no store expected") }, () => {
  test("roundtrip", () => {
    store.write('{"token":"aaa.bbb.ccc"}');
    assert.equal(store.read(), '{"token":"aaa.bbb.ccc"}');
  });

  test("large value roundtrip", () => {
    const value = "x".repeat(5000);
    store.write(value);
    assert.equal(store.read(), value);
  });

  test("overwrite and delete", () => {
    store.write("first");
    store.write("second");
    assert.equal(store.read(), "second");
    store.delete();
    assert.equal(store.read(), null);
    store.delete(); // deleting nothing is fine
  });
});

test("findOnPath finds executables only in absolute PATH entries", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "p4u-path-"));
  const file = path.join(dir, "fake-tool");
  fs.writeFileSync(file, "#!/bin/sh\n", { mode: 0o755 });
  assert.equal(findOnPath("fake-tool", { PATH: dir }), file);
  assert.equal(findOnPath("fake-tool", {}), null);
  const cwd = process.cwd();
  process.chdir(dir);
  try {
    assert.equal(findOnPath("fake-tool", { PATH: "." }), null); // the file is right here
  } finally {
    process.chdir(cwd);
  }
});

describe("Windows store", { skip: !isWindows && "Windows only" }, () => {
  const service = testService();
  // A non-ASCII lock path proves that the path survives the console code page.
  const lockPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "p4u-zámek-")), "plus4u-login", "cache.lock");
  const win = new WindowsStore(service, lockPath);
  const raw = (ops) => runCredentialHelper(lockPath, ops);
  const writeRaw = (part, bytes) => raw([`W ${win.target(part)} ${Buffer.from(bytes).toString("base64")}`]);
  const readPart = (part) => {
    const [bytes] = raw([`R ${win.target(part)}`]);
    return bytes === null ? null : bytes.toString("utf16le");
  };

  after(() => { if (isWindows) win.delete(); });

  test("the helper script is one line without double quotes", () => {
    assert.ok(!POWERSHELL_HELPER.includes('"'));
    assert.ok(!/[\r\n]/.test(POWERSHELL_HELPER));
  });

  test("a missing credential reads as null and the lock file is created", () => {
    assert.deepEqual(raw([`R ${win.target(7)}`]), [null]);
    assert.ok(fs.existsSync(lockPath));
  });

  test("chunks are created and cleaned up", () => {
    win.write("y".repeat(5000));
    assert.equal(JSON.parse(readPart()).chunks, 5);
    assert.notEqual(readPart(5), null);
    win.write("short");
    assert.equal(readPart(), "short");
    for (let i = 1; i <= 5; i += 1) assert.equal(readPart(i), null);
  });

  test("the chunk index has the format of Python's json.dumps", () => {
    win.write("q".repeat(3000));
    assert.match(readPart(), /^\{"chunks": 3, "sha256": "[0-9a-f]{64}"\}$/);
  });

  test("delete removes chunks when the index is lost", () => {
    win.write("z".repeat(5000));
    raw([`D ${win.target()}`]);
    win.delete();
    for (let i = 1; i <= 5; i += 1) assert.equal(readPart(i), null);
  });

  test("overwrite removes chunks when the index is lost", () => {
    win.write("z".repeat(5000));
    raw([`D ${win.target()}`]);
    win.write("small");
    for (let i = 1; i <= 5; i += 1) assert.equal(readPart(i), null);
  });

  test("a large value outside the Basic Multilingual Plane roundtrips", () => {
    const value = "a😀".repeat(2000);
    win.write(value);
    assert.equal(win.read(), value);
    for (const part of WindowsStore.split(value)) {
      assert.ok(part.length <= WindowsStore.CHUNK_UNITS);
      assert.ok(!/^[\uDC00-\uDFFF]/.test(part) && !/[\uD800-\uDBFF]$/.test(part));
    }
  });

  test("a tampered chunk index is ignored quickly", () => {
    const index = JSON.stringify({ chunks: 1000000, sha256: "0" });
    writeRaw(undefined, Buffer.from(index, "utf16le"));
    const started = Date.now();
    assert.equal(win.read(), index);
    assert.ok(Date.now() - started < 5000);
  });

  test("a corrupt UTF-16 entry reads as missing", () => {
    writeRaw(undefined, [0x41]);
    assert.equal(win.read(), null);
    writeRaw(undefined, [0x00, 0xd8]); // a lone high surrogate
    assert.equal(win.read(), null);
  });

  test("parts of two different values read as missing", () => {
    win.write("a".repeat(5000));
    writeRaw(1, Buffer.from("b".repeat(1200), "utf16le"));
    assert.equal(win.read(), null);
  });

  test("a chunk index without a digest reads as missing", () => {
    win.write("c".repeat(5000));
    writeRaw(undefined, Buffer.from('{"chunks": 5}', "utf16le"));
    assert.equal(win.read(), null);
  });

  test("an unknown operation is refused", () => {
    assert.throws(() => raw(["X something"]), /unknown operation/);
  });

  test("a writer waits for another process that holds the lock", async () => {
    const powershell = path.win32.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const holder = spawn(powershell, ["-NoProfile", "-NonInteractive", "-Command",
      `$f = [IO.File]::Open('${lockPath}', 'OpenOrCreate', 'ReadWrite', 'ReadWrite'); $f.Lock(0, 1); `
      + "[Console]::Out.WriteLine('locked'); [Threading.Thread]::Sleep(1500); $f.Unlock(0, 1); $f.Dispose()"],
    { stdio: ["ignore", "pipe", "inherit"] });
    await new Promise((resolve) => holder.stdout.once("data", resolve));
    const started = Date.now();
    win.write("after the lock");
    assert.ok(Date.now() - started >= 700, "the write did not wait for the lock");
    assert.equal(win.read(), "after the lock");
    await new Promise((resolve) => holder.on("close", resolve));
  });

  test("without LOCALAPPDATA the store refuses to work", () => {
    assert.throws(() => new WindowsStore(service, null).read(), /LOCALAPPDATA is unavailable/);
  });
});

describe("fake security and secret-tool", { skip: isWindows && "needs /bin/sh" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "p4u-fake-"));
  const log = path.join(dir, "log");
  const script = (name, body) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/bin/sh\necho "ARGS $*" >> '${log}'\n${body}\n`, { mode: 0o755 });
    return file;
  };

  test("a keychain write that does not stick fails", () => {
    const exe = script("security-ignores-writes", "cat > /dev/null; exit 0");
    assert.throws(() => new MacKeychainStore("plus4u-login-test", exe).write("value"), /Keychain write failed/);
  });

  test("the keychain value travels as hex on stdin", () => {
    fs.rmSync(log, { force: true });
    const exe = script("security-records", `case "$1" in -i) cat >> '${log}';; find-generic-password) printf 'value\\n';; esac`);
    new MacKeychainStore("plus4u-login-test", exe).write("value");
    const recorded = fs.readFileSync(log, "utf8");
    assert.match(recorded, /add-generic-password -U -s plus4u-login-test -a token -X 76616c7565/);
    assert.doesNotMatch(recorded.split("\n").filter((l) => l.startsWith("ARGS")).join("\n"), /value|76616c7565/);
  });

  test("an unsafe keychain service name is refused", () => {
    assert.throws(() => new MacKeychainStore("a b; delete-keychain x"), /unsafe keychain service name/);
  });

  test("secret-tool gets the secret only on stdin", () => {
    fs.rmSync(log, { force: true });
    const exe = script("secret-tool-records", `cat >> '${log}.stdin'`);
    new SecretToolStore("plus4u-login-test", exe).write("SECRET-VALUE");
    assert.doesNotMatch(fs.readFileSync(log, "utf8"), /SECRET-VALUE/);
    assert.equal(fs.readFileSync(`${log}.stdin`, "utf8"), "SECRET-VALUE");
    assert.match(fs.readFileSync(log, "utf8"), /ARGS store --label=plus4u-login token service plus4u-login-test account token/);
  });

  test("secret-tool lookup results", () => {
    const found = script("st-found", "printf 'VALUE'");
    const missing = script("st-missing", "exit 1");
    const broken = script("st-broken", "echo 'locked collection' >&2; exit 1");
    assert.equal(new SecretToolStore("s", found).read(), "VALUE");
    assert.equal(new SecretToolStore("s", missing).read(), null);
    assert.throws(() => new SecretToolStore("s", broken).read(), /secret-tool lookup failed: locked collection/);
    new SecretToolStore("s", missing).delete(); // nothing to clear is fine
    assert.throws(() => new SecretToolStore("s", broken).delete(), /secret-tool clear failed/);
  });
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `node --test test/store.test.mjs`
Expected: FAIL, `SyntaxError: The requested module '../plus4u-login.mjs' does not provide an export named 'MacKeychainStore'`.

- [ ] **Step 3: Append the store section to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// OS secret stores, shared with plus4u_login.py. Each has name, read() -> string|null,
// write(string), delete(); errors throw. A secret travels to a child process only through
// stdin and back only through stdout, never in argv or the environment.
// --------------------------------------------------------------------------------------

const STORE_TIMEOUT_MS = 120 * 1000; // leaves time to answer a keyring unlock prompt

function runChild(file, args, input, what) {
  const result = spawnSync(file, args, {
    input, encoding: "utf8", timeout: STORE_TIMEOUT_MS, windowsHide: true, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw new Error(`${what} failed: ${errorText(result.error)}`);
  return result;
}

/** Windows PowerShell 5.1 script that reads, writes and deletes generic credentials under
 *  the cache lock. One line, no double quotes, no cmdlets: only .NET types, so neither
 *  profiles nor modules are loaded. Input: line 1 is the lock path as base64 of UTF-16LE,
 *  then "R <target>", "W <target> <base64 blob>" or "D <target>" per line. Output: per R,
 *  "+<base64 blob>" or "-" when missing. Exit 1 error (message on stderr, codes only),
 *  2 unknown operation, 4 Constrained Language Mode. */
export const POWERSHELL_HELPER = [
  "$ErrorActionPreference = 'Stop';",
  "if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 4 };",
  "$M = [Runtime.InteropServices.Marshal]; $p = [IntPtr]::Size;",
  "$ab = [AppDomain]::CurrentDomain.DefineDynamicAssembly([Reflection.AssemblyName]::new('P4ULoginNative'), [Reflection.Emit.AssemblyBuilderAccess]::Run);",
  "$tb = $ab.DefineDynamicModule('P4ULoginNative').DefineType('P4ULogin.Native', 'Public,Class,Sealed,Abstract');",
  "$di = [Runtime.InteropServices.DllImportAttribute]; $ctor = $di.GetConstructor([Type[]]@([string]));",
  "$fields = [Reflection.FieldInfo[]]@($di.GetField('SetLastError'), $di.GetField('CharSet'), $di.GetField('ExactSpelling'));",
  "$values = [object[]]@($true, [Runtime.InteropServices.CharSet]::Unicode, $true);",
  "$ops = [Reflection.Emit.OpCodes]; $gle = $M.GetMethod('GetLastWin32Error');",
  "$defs = @(@('CredReadW', [bool], [Type[]]@([string], [int], [int], [IntPtr].MakeByRefType())), @('CredWriteW', [bool], [Type[]]@([IntPtr], [int])), @('CredDeleteW', [bool], [Type[]]@([string], [int], [int])), @('CredFree', [void], [Type[]]@([IntPtr])));",
  "foreach ($d in $defs) {",
  "$pm = $tb.DefineMethod($d[0], [Reflection.MethodAttributes]'Public,Static,PinvokeImpl', $d[1], $d[2]);",
  "$pm.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ctor, [object[]]@('advapi32.dll'), $fields, $values));",
  "if ($d[1] -eq [bool]) { $wm = $tb.DefineMethod($d[0] + 'Err', [Reflection.MethodAttributes]'Public,Static', [int], $d[2]); $il = $wm.GetILGenerator(); $ok = $il.DefineLabel(); for ($i = 0; $i -lt $d[2].Length; $i++) { $il.Emit($ops::Ldarg_S, [byte]$i) }; $il.Emit($ops::Call, $pm); $il.Emit($ops::Brtrue_S, $ok); $il.Emit($ops::Call, $gle); $il.Emit($ops::Ret); $il.MarkLabel($ok); $il.Emit($ops::Ldc_I4_0); $il.Emit($ops::Ret) }",
  "};",
  "$N = $tb.CreateType();",
  "$lockPath = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([Console]::In.ReadLine()));",
  "[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($lockPath));",
  "$lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite);",
  "try {",
  "$sw = [Diagnostics.Stopwatch]::StartNew();",
  "while ($true) { try { $lock.Lock(0, 1); break } catch [IO.IOException] { if ($sw.ElapsedMilliseconds -gt 15000) { [Console]::Error.Write('the credential cache is locked by another process'); exit 1 }; [Threading.Thread]::Sleep(50) } };",
  "try {",
  "while ($null -ne ($line = [Console]::In.ReadLine())) {",
  "if ($line.Length -eq 0) { continue };",
  "$parts = $line.Split([char]32); $op = $parts[0]; $target = $parts[1];",
  "if ($op -ceq 'R') {",
  "$ptr = [IntPtr]::Zero; $e = $N::CredReadWErr($target, 1, 0, [ref]$ptr);",
  "if ($e -eq 1168) { [Console]::Out.WriteLine('-'); continue };",
  "if ($e -ne 0) { [Console]::Error.Write('CredReadW failed: ' + $e); exit 1 };",
  "try { $size = $M::ReadInt32($ptr, 16 + 2 * $p); $bytes = [byte[]]::new($size); if ($size -gt 0) { $M::Copy($M::ReadIntPtr($ptr, 16 + 3 * $p), $bytes, 0, $size) }; [Console]::Out.WriteLine('+' + [Convert]::ToBase64String($bytes)) } finally { $N::CredFree($ptr) }",
  "} elseif ($op -ceq 'W') {",
  // CREDENTIALW: Type at 4, TargetName at 8, CredentialBlobSize at 16+2p, CredentialBlob at
  // 16+3p, Persist at 16+4p, UserName at 24+6p, size 24+7p (p = pointer size). Type 1 is
  // generic, Persist 2 is local machine (does not roam), as in plus4u_login.py.
  "$bytes = [Convert]::FromBase64String($parts[2]); $size = 24 + 7 * $p;",
  "$cred = $M::AllocHGlobal($size); $blob = $M::AllocHGlobal([Math]::Max(1, $bytes.Length)); $t = $M::StringToHGlobalUni($target); $u = $M::StringToHGlobalUni('token');",
  "try {",
  "for ($i = 0; $i -lt $size; $i += 4) { $M::WriteInt32($cred, $i, 0) };",
  "$M::Copy($bytes, 0, $blob, $bytes.Length);",
  "$M::WriteInt32($cred, 4, 1); $M::WriteIntPtr($cred, 8, $t); $M::WriteInt32($cred, 16 + 2 * $p, $bytes.Length); $M::WriteIntPtr($cred, 16 + 3 * $p, $blob); $M::WriteInt32($cred, 16 + 4 * $p, 2); $M::WriteIntPtr($cred, 24 + 6 * $p, $u);",
  "$e = $N::CredWriteWErr($cred, 0); if ($e -ne 0) { [Console]::Error.Write('CredWriteW failed: ' + $e); exit 1 }",
  "} finally { for ($i = 0; $i -lt $bytes.Length; $i++) { $M::WriteByte($blob, $i, 0) }; [Array]::Clear($bytes, 0, $bytes.Length); $M::FreeHGlobal($blob); $M::FreeHGlobal($cred); $M::FreeHGlobal($t); $M::FreeHGlobal($u) }",
  "} elseif ($op -ceq 'D') {",
  "$e = $N::CredDeleteWErr($target, 1, 0); if ($e -ne 0 -and $e -ne 1168) { [Console]::Error.Write('CredDeleteW failed: ' + $e); exit 1 }",
  "} else { [Console]::Error.Write('unknown operation'); exit 2 }",
  "}",
  "} finally { $lock.Unlock(0, 1) }",
  "} finally { $lock.Dispose() }",
].join(" ");

function powershellPath(env = process.env) {
  return path.win32.join(env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

/** Runs the helper once: all ops happen under the cache lock. One entry per "R" op:
 *  the blob, or null when the credential does not exist. */
export function runCredentialHelper(lockPath, ops) {
  const input = `${[Buffer.from(lockPath, "utf16le").toString("base64"), ...ops].join("\n")}\n`;
  const result = runChild(powershellPath(),
    ["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", POWERSHELL_HELPER], input, "PowerShell credential helper");
  if (result.status === 4) throw new Error("PowerShell runs in Constrained Language Mode");
  if (result.status !== 0) {
    throw new Error(printable(result.stderr.trim()) || `PowerShell credential helper exited with ${result.status}`);
  }
  return result.stdout.split(/\r?\n/).filter(Boolean).map((line) => (line === "-" ? null : Buffer.from(line.slice(1), "base64")));
}

const UTF16 = new TextDecoder("utf-16le", { fatal: true, ignoreBOM: true });

function decodeUtf16(bytes) {
  if (bytes === null) return null;
  try {
    return UTF16.decode(bytes);
  } catch {
    return null; // corrupt entry: treat as missing
  }
}

/** Generic credentials in Windows Credential Manager (DPAPI-encrypted per user), in the
 *  layout of plus4u_login.py. A credential holds at most 2560 bytes of UTF-16, so a longer
 *  value is split into "<service>/token/1..N" and the main entry holds
 *  {"chunks": N, "sha256": "<of the value>"}. Each call is one helper run under the lock
 *  that plus4u_login.py also takes. The digest detects incomplete writes. */
export class WindowsStore {
  static LIMIT_BYTES = 2560;
  static CHUNK_UNITS = 1200; // UTF-16 code units per chunk (2400 bytes)
  static MAX_CHUNKS = 64; // bounds reading a tampered index

  constructor(service, lockPath = process.env.LOCALAPPDATA
    ? path.win32.join(process.env.LOCALAPPDATA, "plus4u-login", "cache.lock") : null) {
    this.name = "Windows Credential Manager";
    this.service = service;
    this.lockPath = lockPath;
  }

  target(part) {
    const base = `${this.service}/${ACCOUNT}`;
    return part ? `${base}/${part}` : base;
  }

  #run(ops) {
    if (!this.lockPath) throw new Error("LOCALAPPDATA is unavailable for the credential cache lock");
    return runCredentialHelper(this.lockPath, ops);
  }

  #write(part, value) {
    return `W ${this.target(part)} ${Buffer.from(value, "utf16le").toString("base64")}`;
  }

  #deleteFrom(first) {
    const ops = [];
    for (let i = first; i <= WindowsStore.MAX_CHUNKS; i += 1) ops.push(`D ${this.target(i)}`);
    return ops;
  }

  static digest(value) {
    return crypto.createHash("sha256").update(value, "utf8").digest("hex");
  }

  /** The index exactly as Python's json.dumps writes it. */
  static index(count, value) {
    return `{"chunks": ${count}, "sha256": "${WindowsStore.digest(value)}"}`;
  }

  /** Parts of at most CHUNK_UNITS UTF-16 code units; a surrogate pair is never cut. */
  static split(value) {
    const parts = [];
    let current = "";
    for (const char of value) {
      if (current.length + char.length > WindowsStore.CHUNK_UNITS) {
        parts.push(current);
        current = "";
      }
      current += char;
    }
    parts.push(current);
    return parts;
  }

  read() {
    const ops = [`R ${this.target()}`];
    for (let i = 1; i <= WindowsStore.MAX_CHUNKS; i += 1) ops.push(`R ${this.target(i)}`);
    const values = this.#run(ops).map(decodeUtf16);
    const raw = values[0];
    const chunks = jsonDict(raw)?.chunks;
    const count = Number.isInteger(chunks) && chunks > 0 && chunks <= WindowsStore.MAX_CHUNKS ? chunks : 0;
    if (!count) return raw;
    const parts = values.slice(1, count + 1);
    if (parts.some((part) => part === null)) return null;
    const value = parts.join("");
    return jsonDict(raw).sha256 === WindowsStore.digest(value) ? value : null;
  }

  write(value) {
    const ops = [];
    let count = 0;
    if (Buffer.byteLength(value, "utf16le") <= WindowsStore.LIMIT_BYTES) {
      ops.push(this.#write(undefined, value));
    } else {
      const parts = WindowsStore.split(value);
      if (parts.length > WindowsStore.MAX_CHUNKS) throw new Error("value too large for Credential Manager");
      count = parts.length;
      parts.forEach((part, i) => ops.push(this.#write(i + 1, part)));
      ops.push(this.#write(undefined, WindowsStore.index(count, value)));
    }
    // Every part above the new count goes, without trusting an index that may be lost.
    this.#run([...ops, ...this.#deleteFrom(count + 1)]);
  }

  delete() {
    this.#run([`D ${this.target()}`, ...this.#deleteFrom(1)]);
  }
}

const SAFE_SERVICE = /^[A-Za-z0-9._-]+$/;

/** Generic password in the user's default keychain through /usr/bin/security. The value
 *  goes in as hex on the stdin of "security -i", never in argv. */
export class MacKeychainStore {
  constructor(service, exe = "/usr/bin/security") {
    // The name is part of the command line that "security -i" reads.
    if (!SAFE_SERVICE.test(service)) throw new Error(`unsafe keychain service name: ${printable(service)}`);
    this.name = "macOS Keychain";
    this.service = service;
    this.exe = exe;
  }

  #run(args, input = "") {
    return runChild(this.exe, args, input, `security ${args[0]}`);
  }

  read() {
    const result = this.#run(["find-generic-password", "-s", this.service, "-a", ACCOUNT, "-w"]);
    if (result.status === 44) return null; // errSecItemNotFound
    if (result.status !== 0) throw new Error(`security find-generic-password failed: ${printable(result.stderr) || "no detail"}`);
    return result.stdout.replace(/\n$/, "");
  }

  write(value) {
    const hex = Buffer.from(value, "utf8").toString("hex");
    const result = this.#run(["-i"], `add-generic-password -U -s ${this.service} -a ${ACCOUNT} -X ${hex}\n`);
    // "security -i" does not report a failed command in its exit code: read it back.
    if (this.read() !== value) throw new Error(`Keychain write failed: ${printable(result.stderr) || "no detail"}`);
  }

  delete() {
    const result = this.#run(["delete-generic-password", "-s", this.service, "-a", ACCOUNT]);
    if (result.status !== 0 && result.status !== 44) {
      throw new Error(`security delete-generic-password failed: ${printable(result.stderr) || "no detail"}`);
    }
  }
}

/** Linux Secret Service (GNOME Keyring, KWallet) through the secret-tool command, as in
 *  plus4u_login.py. */
export class SecretToolStore {
  constructor(service, exe) {
    this.name = "Secret Service (secret-tool)";
    this.exe = exe;
    this.attrs = ["service", service, "account", ACCOUNT];
  }

  #run(action, extra = [], input = "") {
    return runChild(this.exe, [action, ...extra, ...this.attrs], input, `secret-tool ${action}`);
  }

  #check(result, action) {
    if (result.status !== 0) throw new Error(`secret-tool ${action} failed: ${printable(result.stderr) || "no detail"}`);
  }

  read() {
    const result = this.#run("lookup");
    if (result.status === 1 && !result.stderr.trim()) return null; // not found
    this.#check(result, "lookup");
    return result.stdout || null;
  }

  write(value) {
    this.#check(this.#run("store", ["--label=plus4u-login token"], value), "store");
  }

  delete() {
    const result = this.#run("clear");
    if (result.status === 1 && !result.stderr.trim()) return; // nothing to clear
    this.#check(result, "clear");
  }
}

/** Like shutil.which, but only absolute PATH entries count: a relative entry would let the
 *  current directory supply the executable. */
export function findOnPath(name, env = process.env) {
  for (const dir of (env.PATH ?? "").split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) continue;
    const file = path.join(dir, name);
    try {
      fs.accessSync(file, fs.constants.X_OK);
      if (fs.statSync(file).isFile()) return file;
    } catch {
      // not here
    }
  }
  return null;
}

/** True where the store is reached through the secret-tool command (Linux, other Unixes). */
export function usesSecretTool() {
  return process.platform !== "win32" && process.platform !== "darwin";
}

/** The platform's secret store, or null when there is none. */
export function openStore(service = SERVICE) {
  if (process.platform === "win32") return new WindowsStore(service);
  if (process.platform === "darwin") {
    if (!fs.existsSync("/usr/bin/security")) {
      eprint("Warning: the OS secret store is not usable (security not found).");
      return null;
    }
    return new MacKeychainStore(service);
  }
  const exe = findOnPath("secret-tool");
  return exe ? new SecretToolStore(service, exe) : null;
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `node --test test/store.test.mjs`
Expected on Windows: PASS for "store", "findOnPath" and "Windows store"; "fake security and secret-tool" is skipped; "the expected store is found" is skipped unless `PLUS4U_TEST_EXPECT_STORE=windows` is set. On Linux and macOS the fake tests run, and the Windows suite is skipped.

- [ ] **Step 5: Check that no test credentials are left behind** (Windows)

Run: `cmdkey /list | findstr plus4u-login-test-node`
Expected: no output.

- [ ] **Step 6: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/store.test.mjs
git commit -m "Node.js variant: OS secret store shared with the Python tool

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: Token cache

**Files:**
- Modify: `nodejs/plus4u-login.mjs` (append after the store section)
- Create: `nodejs/test/cache.test.mjs`

**Interfaces:**
- Consumes: `CONFIG`, `TOKEN_BUFFER_MS`, `eprint`, `errorText`, `iso`, `jsonDict`, `jwtClaims` (Task 1); `Store` (Task 2).
- Produces:
  - `asciiJson(value: object): string` (compact JSON with every non-ASCII character escaped, like Python's `json.dumps`)
  - `readCache(store: Store): { token: string, expiresAt: Date, uuIdentity: unknown } | null`
  - `writeCache(store: Store, token: string, expiresAt: Date | number): void`

- [ ] **Step 1: Write the failing tests `nodejs/test/cache.test.mjs`**

```js
import assert from "node:assert/strict";
import fs from "node:fs";
import { after, describe, test } from "node:test";
import { CONFIG, asciiJson, openStore, readCache, writeCache } from "../plus4u-login.mjs";
import { REPO_ROOT, makeJwt, memoryStore, run, testService } from "./helpers.mjs";

const TOKEN = makeJwt({ uuidentity: "1-2345-1" });
const inMinutes = (m) => new Date(Date.now() + m * 60000);

function entry(overrides = {}) {
  return JSON.stringify({
    version: 2, token: TOKEN, expiresAt: inMinutes(60).toISOString(),
    provider: CONFIG.uri, client: CONFIG.clientId, ...overrides,
  });
}

test("a written cache entry is read back", () => {
  const store = memoryStore();
  const expiry = inMinutes(60);
  writeCache(store, TOKEN, expiry);
  assert.deepEqual(JSON.parse(store.value), {
    version: 2, token: TOKEN, expiresAt: expiry.toISOString(), provider: CONFIG.uri, client: CONFIG.clientId,
  });
  const cached = readCache(store);
  assert.equal(cached.token, TOKEN);
  assert.equal(cached.uuIdentity, "1-2345-1");
  assert.equal(cached.expiresAt.getTime(), expiry.getTime());
});

test("another provider or client is ignored", () => {
  assert.equal(readCache(memoryStore(entry({ provider: "https://other.example/oidc" }))), null);
  assert.equal(readCache(memoryStore(entry({ client: "other-client" }))), null);
});

test("a token close to expiry is ignored", () => {
  assert.equal(readCache(memoryStore(entry({ expiresAt: inMinutes(4).toISOString() }))), null);
  assert.notEqual(readCache(memoryStore(entry({ expiresAt: inMinutes(6).toISOString() }))), null);
});

test("bad entries are ignored", () => {
  for (const value of [
    null, "", "not json", "[]", entry({ version: 1 }), entry({ version: undefined }),
    entry({ token: 5 }), entry({ token: "not-a-jwt" }), entry({ token: `${TOKEN}\n` }),
    entry({ expiresAt: 5 }), entry({ expiresAt: "tomorrow" }),
    entry({ expiresAt: inMinutes(60).toISOString().replace("Z", "") }),
  ]) {
    assert.equal(readCache(memoryStore(value)), null, String(value));
  }
});

test("a store that refuses to read counts as no cached token, with a warning", (t) => {
  const messages = [];
  t.mock.method(fs, "writeSync", (fd, data) => { messages.push(String(data)); return String(data).length; });
  const store = { name: "locked", read() { throw new Error("keyring locked"); } };
  assert.equal(readCache(store), null);
  assert.match(messages.join(""), /Warning: cannot read the token cache \(locked\): keyring locked/);
});

test("a store that refuses to write only warns", (t) => {
  const messages = [];
  t.mock.method(fs, "writeSync", (fd, data) => { messages.push(String(data)); return String(data).length; });
  writeCache({ name: "locked", write() { throw new Error("denied"); } }, TOKEN, inMinutes(60));
  assert.match(messages.join(""), /Warning: the token was not cached \(locked\): denied/);
  assert.doesNotMatch(messages.join(""), new RegExp(TOKEN.split(".")[1]));
});

test("asciiJson escapes like Python's json.dumps with compact separators", () => {
  assert.equal(asciiJson({ a: "é😀\u007f", b: 1 }), '{"a":"\\u00e9\\ud83d\\ude00\u007f","b":1}');
  const store = memoryStore();
  writeCache(store, TOKEN, inMinutes(60));
  assert.match(store.value, /^[\x00-\x7f]*$/);
  assert.ok(store.value.startsWith('{"version":2,"token":'));
});

// The cache is shared with plus4u_login.py: each tool must read what the other wrote.
const PYTHON = process.env.PLUS4U_TEST_PYTHON;
const PY_SCRIPT = [
  "import sys",
  "from datetime import datetime, timedelta, timezone",
  "sys.path.insert(0, sys.argv[1])",
  "import plus4u_login as m",
  "m.KEYRING_SERVICE = sys.argv[2]",
  "store = m.open_store()",
  "if sys.argv[3] == 'read':",
  "    cached = m.read_cache(store)",
  "    sys.stdout.write(cached['token'] if cached else '')",
  "else:",
  "    m.write_cache(store, sys.argv[4], datetime.now(timezone.utc) + timedelta(hours=1))",
].join("\n");

describe("interoperability with plus4u_login.py", { skip: !PYTHON && "PLUS4U_TEST_PYTHON not set" }, () => {
  const service = testService();
  const store = openStore(service);
  const python = (...args) => run(PYTHON, ["-I", "-c", PY_SCRIPT, REPO_ROOT, service, ...args]);
  const tokens = {
    short: makeJwt({ uuidentity: "1-2345-1" }),
    // Longer than 1280 characters: split into chunks on Windows.
    chunked: makeJwt({ uuidentity: "1-2345-1", pad: "x".repeat(3000) }),
  };

  after(() => { try { store?.delete(); } catch { /* best effort */ } });

  for (const [kind, token] of Object.entries(tokens)) {
    test(`Python reads a ${kind} token that Node cached`, async () => {
      writeCache(store, token, inMinutes(60));
      const result = await python("read");
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stdout, token);
    });

    test(`Node reads a ${kind} token that Python cached`, async () => {
      store.delete();
      const result = await python("write", token);
      assert.equal(result.code, 0, result.stderr);
      assert.equal(readCache(store)?.token, token);
    });
  }
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `node --test test/cache.test.mjs`
Expected: FAIL, `does not provide an export named 'readCache'`.

- [ ] **Step 3: Append the cache section to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// Token cache
// --------------------------------------------------------------------------------------

const ISO_WITH_ZONE = /(?:Z|[+-]\d\d:\d\d)$/;

/** {token, expiresAt, uuIdentity} if a usable token for this provider is cached, else null. */
export function readCache(store) {
  let raw;
  try {
    raw = store.read();
  } catch (err) {
    eprint(`Warning: cannot read the token cache (${store.name}): ${errorText(err)}`);
    return null;
  }
  const cached = jsonDict(raw);
  if (!cached || cached.version !== 2) return null; // older formats are not trusted
  if (cached.provider !== CONFIG.uri || cached.client !== CONFIG.clientId) return null;
  const { token, expiresAt } = cached;
  if (typeof token !== "string" || typeof expiresAt !== "string" || !ISO_WITH_ZONE.test(expiresAt)) return null;
  const expiry = Date.parse(expiresAt);
  if (Number.isNaN(expiry)) return null;
  let claims;
  try {
    claims = jwtClaims(token);
  } catch {
    return null;
  }
  if (expiry - Date.now() <= TOKEN_BUFFER_MS) return null;
  return { token, expiresAt: new Date(expiry), uuIdentity: claims.uuidentity ?? null };
}

/** Compact JSON with every non-ASCII character escaped, as plus4u_login.py writes it with
 *  json.dumps(..., separators=(",", ":")). The macOS keychain tool prints ASCII as text. */
export function asciiJson(value) {
  return JSON.stringify(value).replace(/[\u0080-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function writeCache(store, token, expiresAt) {
  const value = { version: 2, token, expiresAt: iso(expiresAt), provider: CONFIG.uri, client: CONFIG.clientId };
  try {
    store.write(asciiJson(value));
  } catch (err) {
    eprint(`Warning: the token was not cached (${store.name}): ${errorText(err)}`);
  }
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `node --test test/cache.test.mjs`
Expected: PASS, 7 tests; the interop suite is skipped.

- [ ] **Step 5: Run the interop tests against the Python tool** (Windows, from `nodejs/`)

Run (PowerShell): `$env:PLUS4U_TEST_PYTHON = (Resolve-Path ..\.python\python.exe).Path; node --test test/cache.test.mjs; Remove-Item Env:PLUS4U_TEST_PYTHON`
Expected: PASS, 11 tests, including the 4 interop tests. Without the portable Python, point the variable at any Python 3.8+.

- [ ] **Step 6: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/cache.test.mjs
git commit -m "Node.js variant: token cache

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: HTTPS client and discovery

**Files:**
- Create: `nodejs/test/fixtures/cert.pem`, `nodejs/test/fixtures/key.pem`, `nodejs/test/http.test.mjs`
- Modify: `nodejs/plus4u-login.mjs` (append after the cache section)

**Interfaces:**
- Consumes: `CONFIG`, `LoginError`, `jsonDict`, `printable` (Task 1).
- Produces:
  - `systemCa(): string[]`
  - `errorSummary(raw: Buffer): string`
  - `httpJson(url: string, body?: object | null, opts?: { ca?: string[] }): Promise<object>`
  - `getMetadata(deps?: { httpJson?, ca? }): Promise<object>`

- [ ] **Step 1: Generate the test-only certificate** (from `nodejs/`)

```bash
mkdir -p test/fixtures
openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=localhost" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
  -keyout test/fixtures/key.pem -out test/fixtures/cert.pem
```

Expected: both files exist. They are test fixtures only; nothing outside `test/` reads them.

- [ ] **Step 2: Write the failing tests `nodejs/test/http.test.mjs`**

```js
import assert from "node:assert/strict";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { CONFIG, LoginError, errorSummary, getMetadata, httpJson } from "../plus4u-login.mjs";
import { ROOT } from "./helpers.mjs";

const cert = fs.readFileSync(path.join(ROOT, "test", "fixtures", "cert.pem"), "utf8");
const key = fs.readFileSync(path.join(ROOT, "test", "fixtures", "key.pem"), "utf8");

describe("httpJson", () => {
  let server;
  let base;
  let lastRequest;

  before(async () => {
    server = https.createServer({ key, cert }, (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        lastRequest = { method: req.method, headers: req.headers, body: Buffer.concat(chunks).toString() };
        const send = (status, body, headers = {}) => {
          res.writeHead(status, { "Content-Type": "application/json", ...headers });
          res.end(body);
        };
        if (req.url === "/ok") send(200, '{"a":1}');
        else if (req.url === "/redirect") send(302, "", { Location: "https://example.invalid/" });
        else if (req.url === "/error") send(400, JSON.stringify({ error: "invalid_grant", error_description: "SECRET-ECHO", uuAppErrorMap: { "uu-oidc/e1": {} } }));
        else if (req.url === "/array") send(200, "[1]");
        else if (req.url === "/html") send(200, "<html>");
        else if (req.url === "/huge") send(200, `{"a":"${"x".repeat(2 * 1024 * 1024)}"}`);
        else send(404, "{}");
      });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `https://127.0.0.1:${server.address().port}`;
  });

  after(() => server.close());

  const opts = () => ({ ca: [cert] });

  test("GET returns the JSON object", async () => {
    assert.deepEqual(await httpJson(`${base}/ok`, null, opts()), { a: 1 });
    assert.equal(lastRequest.method, "GET");
    assert.equal(lastRequest.headers.accept, "application/json");
  });

  test("POST sends the body as JSON", async () => {
    await httpJson(`${base}/ok`, { code: "c" }, opts());
    assert.equal(lastRequest.method, "POST");
    assert.equal(lastRequest.headers["content-type"], "application/json");
    assert.deepEqual(JSON.parse(lastRequest.body), { code: "c" });
  });

  test("redirects are not followed", async () => {
    await assert.rejects(httpJson(`${base}/redirect`, null, opts()),
      (err) => err instanceof LoginError && err.message === `HTTP 302 from 127.0.0.1:${server.address().port}`);
  });

  test("an HTTP error reports error codes only", async () => {
    await assert.rejects(httpJson(`${base}/error`, null, opts()), (err) => {
      assert.ok(err instanceof LoginError);
      assert.match(err.message, /^HTTP 400 from 127\.0\.0\.1:\d+ \(invalid_grant, uu-oidc\/e1\)$/);
      assert.doesNotMatch(err.message, /SECRET-ECHO/);
      return true;
    });
  });

  test("a response that is not a JSON object is refused", async () => {
    for (const p of ["/array", "/html"]) {
      await assert.rejects(httpJson(`${base}${p}`, null, opts()), /Unexpected response from 127\.0\.0\.1/);
    }
  });

  test("a response over 1 MiB is refused", async () => {
    await assert.rejects(httpJson(`${base}/huge`, null, opts()), /too large/);
  });

  test("an untrusted certificate is a connection error", async () => {
    await assert.rejects(httpJson(`${base}/ok`), (err) => err instanceof LoginError && /^Cannot reach 127\.0\.0\.1:\d+: /.test(err.message));
  });

  test("a connection error becomes a LoginError", async () => {
    await assert.rejects(httpJson("https://127.0.0.1:1/x", null, opts()), (err) => err instanceof LoginError && /^Cannot reach 127\.0\.0\.1:1: /.test(err.message));
  });

  test("a non-HTTPS endpoint is refused", async () => {
    await assert.rejects(httpJson("http://127.0.0.1/x"), /Refusing non-HTTPS OIDC endpoint/);
    await assert.rejects(httpJson("not a url"), /Refusing non-HTTPS OIDC endpoint/);
  });
});

test("errorSummary keeps only codes", () => {
  assert.equal(errorSummary(Buffer.from('{"error":"x","error_description":"secret"}')), " (x)");
  assert.equal(errorSummary(Buffer.from('{"uuAppErrorMap":{"a/b":{"message":"secret"}}}')), " (a/b)");
  assert.equal(errorSummary(Buffer.from("<html>")), "");
  assert.equal(errorSummary(Buffer.from("{}")), "");
});

describe("getMetadata", () => {
  const meta = (overrides = {}) => ({
    issuer: CONFIG.uri,
    authorization_endpoint: "https://idp.example/authorize",
    token_endpoint: "https://idp.example/token",
    ...overrides,
  });
  const deps = (value) => ({ httpJson: async () => value });

  test("returns valid metadata and accepts an issuer with a trailing slash", async () => {
    assert.equal((await getMetadata(deps(meta()))).token_endpoint, "https://idp.example/token");
    await getMetadata(deps(meta({ issuer: `${CONFIG.uri}/` })));
  });

  test("refuses another issuer", async () => {
    await assert.rejects(getMetadata(deps(meta({ issuer: "https://other.example" }))), /names another issuer than PLUS4U_OIDC_URI/);
    await assert.rejects(getMetadata(deps(meta({ issuer: 5 }))), /names another issuer/);
  });

  test("refuses endpoints that are not HTTPS", async () => {
    await assert.rejects(getMetadata(deps(meta({ token_endpoint: "http://idp.example/token" }))), /no HTTPS token_endpoint/);
    await assert.rejects(getMetadata(deps(meta({ authorization_endpoint: undefined }))), /no HTTPS authorization_endpoint/);
  });

  test("asks for the well-known document", async () => {
    let asked;
    await getMetadata({ httpJson: async (url) => { asked = url; return meta(); } });
    assert.equal(asked, `${CONFIG.uri}/.well-known/openid-configuration`);
  });
});

test("live Plus4U discovery", { skip: process.env.PLUS4U_TEST_SKIP_NETWORK ? "PLUS4U_TEST_SKIP_NETWORK" : false }, async () => {
  const meta = await getMetadata();
  assert.ok(meta.code_challenge_methods_supported.includes("S256"));
});
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `node --test test/http.test.mjs`
Expected: FAIL, `does not provide an export named 'errorSummary'`.

- [ ] **Step 4: Append the HTTPS section to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// OIDC over HTTPS (system certificate store, redirects refused)
// --------------------------------------------------------------------------------------

let systemCaCache;

/** The operating system's trusted certificates, plus NODE_EXTRA_CA_CERTS. */
export function systemCa() {
  systemCaCache ??= [...tls.getCACertificates("system"), ...tls.getCACertificates("extra")];
  return systemCaCache;
}

/** Only error codes from an error response, never its echoed input values. */
export function errorSummary(raw) {
  const body = jsonDict(raw);
  if (!body) return "";
  const codes = typeof body.error === "string" ? [body.error] : [];
  const map = body.uuAppErrorMap;
  if (map && typeof map === "object" && !Array.isArray(map)) codes.push(...Object.keys(map));
  return codes.length ? ` (${printable(codes.join(", "))})` : "";
}

export function httpJson(url, body = null, { ca } = {}) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    parsed = null;
  }
  if (!parsed || parsed.protocol !== "https:") {
    return Promise.reject(new LoginError(`Refusing non-HTTPS OIDC endpoint: ${printable(url)}`));
  }
  const host = parsed.host;
  const data = body === null ? null : Buffer.from(JSON.stringify(body), "utf8");
  const headers = { Accept: "application/json" };
  if (data) Object.assign(headers, { "Content-Type": "application/json", "Content-Length": data.length });
  return new Promise((resolve, reject) => {
    // agent: false, so no pooled connection keeps the process alive; redirects are never followed.
    const req = https.request(parsed, {
      method: data ? "POST" : "GET", headers, ca: ca ?? systemCa(), agent: false, timeout: HTTP_TIMEOUT_MS,
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > MAX_RESPONSE_BYTES) req.destroy(new LoginError(`Response from ${host} is too large`));
        else chunks.push(chunk);
      });
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new LoginError(`HTTP ${res.statusCode} from ${host}${errorSummary(raw)}`));
          return;
        }
        const result = jsonDict(raw);
        if (result) resolve(result);
        else reject(new LoginError(`Unexpected response from ${host}`));
      });
    });
    req.on("timeout", () => req.destroy(new Error("timed out")));
    req.on("error", (err) => reject(err instanceof LoginError
      ? err : new LoginError(`Cannot reach ${host}: ${printable(err.message || err.code || String(err))}`)));
    req.end(data ?? undefined);
  });
}

function isHttpsUrl(value) {
  try {
    return typeof value === "string" && new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

export async function getMetadata(deps = {}) {
  const request = deps.httpJson ?? httpJson;
  const meta = await request(`${CONFIG.uri}/.well-known/openid-configuration`, null, { ca: deps.ca });
  if (typeof meta.issuer !== "string" || meta.issuer.replace(/\/+$/, "") !== CONFIG.uri) {
    throw new LoginError("OIDC metadata names another issuer than PLUS4U_OIDC_URI");
  }
  for (const key of ["authorization_endpoint", "token_endpoint"]) {
    if (!isHttpsUrl(meta[key])) throw new LoginError(`OIDC metadata has no HTTPS ${key}`);
  }
  return meta;
}
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `node --test test/http.test.mjs`
Expected: PASS. The live discovery test passes with network access; with `PLUS4U_TEST_SKIP_NETWORK=1` it is skipped.

- [ ] **Step 6: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/http.test.mjs nodejs/test/fixtures/cert.pem nodejs/test/fixtures/key.pem
git commit -m "Node.js variant: HTTPS client and OIDC discovery

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: Loopback callback server

**Files:**
- Modify: `nodejs/plus4u-login.mjs` (append after the HTTPS section)
- Create: `nodejs/test/callback.test.mjs`

**Interfaces:**
- Consumes: `LoginError`, `printable` (Task 1).
- Produces:
  - `startCallback(state: string, opts?: { listen?: (server, host, port) => Promise<void> }): Promise<{ port: number, cb: Callback, servers: http.Server[] }>`
    where `Callback = { code: string|null, error: string|null, done: boolean, promise: Promise<void> }`
  - `stopCallback(servers: http.Server[]): void`
  - `listenOn(server, host, port): Promise<void>` (the default `listen`)

- [ ] **Step 1: Write the failing tests `nodejs/test/callback.test.mjs`**

```js
import assert from "node:assert/strict";
import net from "node:net";
import { test } from "node:test";
import { listenOn, startCallback, stopCallback } from "../plus4u-login.mjs";
import { httpGet } from "./helpers.mjs";

const STATE = "0123456789abcdef0123456789abcdef";

async function withCallback(fn, opts) {
  const started = await startCallback(STATE, opts);
  try {
    return await fn(started);
  } finally {
    stopCallback(started.servers);
  }
}

test("rejects bad requests", () => withCallback(async ({ port, cb }) => {
  const cases = [
    [`/other?code=c&state=${STATE}`, 404],
    ["/?code=c&state=wrong", 400],
    ["/?code=c", 400],
    [`/?code=c&state=${STATE}&state=${STATE}`, 400],
    [`/?state=${STATE}`, 400],
    [`/?code=%20&state=${STATE}`, 400],
    [`/?code=a&code=b&state=${STATE}`, 400],
  ];
  for (const [path, status] of cases) {
    assert.equal((await httpGet("127.0.0.1", port, path)).status, status, path);
  }
  assert.equal(cb.done, false);
}));

test("accepts one valid callback, on IPv4 and IPv6, despite an idle preconnect", () => withCallback(async ({ port, cb, servers }) => {
  const idle = net.connect(port, "127.0.0.1");
  await new Promise((resolve) => idle.once("connect", resolve));
  const host = servers.length === 2 ? "::1" : "127.0.0.1";
  const res = await httpGet(host, port, `/?code=the-code&state=${STATE}`);
  assert.equal(res.status, 200);
  assert.match(res.body, /Login successful/);
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal(res.headers.server, undefined);
  await cb.promise;
  assert.equal(cb.code, "the-code");
  assert.equal((await httpGet("127.0.0.1", port, `/?code=other&state=${STATE}`)).status, 404);
  assert.equal(cb.code, "the-code");
  idle.destroy();
}));

test("reports a provider error", () => withCallback(async ({ port, cb }) => {
  const res = await httpGet("127.0.0.1", port, `/?error=access_denied&error_description=User%0Acancelled&state=${STATE}`);
  assert.equal(res.status, 400);
  await cb.promise;
  assert.equal(cb.error, "Sign-in failed: access_denied Usercancelled");
  assert.equal(cb.code, null);
}));

test("the result survives a browser that hangs up before the reply", () => withCallback(async ({ port, cb }) => {
  const socket = net.connect(port, "127.0.0.1");
  await new Promise((resolve) => socket.once("connect", resolve));
  // Hang up as soon as the request has left, before any reply can arrive.
  socket.write(`GET /?code=early&state=${STATE} HTTP/1.1\r\nHost: localhost\r\n\r\n`, () => socket.destroy());
  await cb.promise;
  assert.equal(cb.code, "early");
}));

test("the port cannot be taken over by a plain bind", () => withCallback(async ({ port }) => {
  const intruder = net.createServer();
  await assert.rejects(new Promise((resolve, reject) => {
    intruder.once("error", reject);
    intruder.listen(port, "127.0.0.1", resolve);
  }), /EADDRINUSE|EACCES/);
}));

test("another port is used when the IPv6 side is taken", async () => {
  let refused = 0;
  const listen = async (server, host, port) => {
    if (host === "::1" && refused === 0) {
      refused += 1;
      throw Object.assign(new Error("in use"), { code: "EADDRINUSE" });
    }
    return listenOn(server, host, port);
  };
  await withCallback(async ({ servers }) => {
    assert.equal(refused, 1);
    assert.ok(servers.length >= 1);
  }, { listen });
});

test("IPv4 alone without an IPv6 loopback", async () => {
  const listen = async (server, host, port) => {
    if (host === "::1") throw Object.assign(new Error("no IPv6"), { code: "EADDRNOTAVAIL" });
    return listenOn(server, host, port);
  };
  await withCallback(async ({ servers, port }) => {
    assert.equal(servers.length, 1);
    assert.equal((await httpGet("127.0.0.1", port, "/?state=x")).status, 400);
  }, { listen });
});

test("gives up after ten taken ports", async () => {
  const listen = async (server, host, port) => {
    if (host === "::1") throw Object.assign(new Error("in use"), { code: "EADDRINUSE" });
    return listenOn(server, host, port);
  };
  await assert.rejects(startCallback(STATE, { listen }), /Could not reserve a loopback port/);
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `node --test test/callback.test.mjs`
Expected: FAIL, `does not provide an export named 'listenOn'`.

- [ ] **Step 3: Append the callback section to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// Loopback callback: 127.0.0.1 and ::1 on the same port
// --------------------------------------------------------------------------------------

function reply(res, status, text) {
  const body = Buffer.from(`<html><body><h2>${text}</h2></body></html>`, "utf8");
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function sameState(value, expected) {
  const given = Buffer.from(value, "utf8");
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

/** Nothing is logged: the request line holds the authorization code. */
function handleCallback(cb, req, res) {
  const url = req.url ?? "";
  const queryAt = url.indexOf("?");
  const pathname = queryAt === -1 ? url : url.slice(0, queryAt);
  if (req.method !== "GET" || pathname !== "/") {
    reply(res, 404, "Not found");
    return;
  }
  const params = new URLSearchParams(queryAt === -1 ? "" : url.slice(queryAt + 1));
  const states = params.getAll("state");
  if (states.length !== 1 || !sameState(states[0], cb.state)) {
    reply(res, 400, "Invalid OAuth state");
    return;
  }
  const codes = params.getAll("code");
  let status;
  let text;
  if (cb.done) {
    [status, text] = [404, "Not found"];
  } else if (codes.length === 1 && codes[0].trim()) {
    cb.code = codes[0];
    [status, text] = [200, "Login successful. You can close this window."];
  } else if (params.has("error") || params.has("uuAppErrorMap")) {
    const detail = ["error", "error_description", "uuAppErrorMap"].filter((k) => params.has(k)).map((k) => params.get(k)).join(" ");
    cb.error = `Sign-in failed: ${printable(detail)}`;
    [status, text] = [400, "Authentication failed"];
  } else {
    [status, text] = [400, "Missing authorization result"];
  }
  if (!cb.done && (cb.code || cb.error)) {
    cb.done = true;
    cb.resolve();
  }
  // Replied only after the result is recorded: a browser that hangs up early cannot lose it.
  reply(res, status, text);
}

function createCallbackServer(cb) {
  // Each connection gets 10 s, so an idle browser preconnect cannot block the callback.
  const server = http.createServer({
    requestTimeout: CALLBACK_CONNECTION_TIMEOUT_MS,
    headersTimeout: CALLBACK_CONNECTION_TIMEOUT_MS,
    keepAliveTimeout: 1000,
  }, (req, res) => handleCallback(cb, req, res));
  server.setTimeout(CALLBACK_CONNECTION_TIMEOUT_MS, (socket) => socket.destroy());
  return server;
}

export function listenOn(server, host, port) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ host, port, exclusive: true }, () => {
      server.off("error", reject);
      resolve();
    });
  });
}

/** Listens on 127.0.0.1 and, when IPv6 exists, ::1 on the same port, so no other local
 *  user can take the ::1 side of http://localhost:<port> and receive the code. */
export async function startCallback(state, { listen = listenOn } = {}) {
  const cb = { state: Buffer.from(state, "utf8"), code: null, error: null, done: false };
  cb.promise = new Promise((resolve) => { cb.resolve = resolve; });
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const v4 = createCallbackServer(cb);
    await listen(v4, "127.0.0.1", 0);
    const { port } = v4.address();
    const v6 = createCallbackServer(cb);
    try {
      await listen(v6, "::1", port);
      return { port, cb, servers: [v4, v6] };
    } catch (err) {
      if (err.code === "EADDRINUSE" || err.code === "EACCES") {
        v4.close(); // ::1:<port> is taken by someone else: pick another port
        continue;
      }
      return { port, cb, servers: [v4] }; // no IPv6 loopback on this machine
    }
  }
  throw new LoginError("Could not reserve a loopback port for the sign-in callback");
}

export function stopCallback(servers) {
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `node --test test/callback.test.mjs`
Expected: PASS, 8 tests.

- [ ] **Step 5: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/callback.test.mjs
git commit -m "Node.js variant: loopback callback server

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: Browser launch and sign-in flow

**Files:**
- Modify: `nodejs/plus4u-login.mjs` (append after the callback section)
- Create: `nodejs/test/signin.test.mjs`

**Interfaces:**
- Consumes: `CONFIG`, `LoginError`, `TOKEN_BUFFER_MS`, `eprint`, `iso`, `jwtClaims`, `printable` (Task 1); `getMetadata`, `httpJson` (Task 4); `startCallback`, `stopCallback` (Task 5).
- Produces:
  - `browserCommand(url: string, platform = process.platform, env = process.env): [string, string[]] | null`
  - `openBrowserQuietly(command: [string, string[]]): Promise<void>`
  - `requireRemainingLifetime(expiresAt: Date | number): void`
  - `browserLogin(opts?: { openBrowser = true, timeoutS = 300 }, deps?: { httpJson?, ca?, browser? }): Promise<{ token: string, expiresAt: Date }>`

- [ ] **Step 1: Write the failing tests `nodejs/test/signin.test.mjs`**

```js
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";
import { CONFIG, LoginError, browserCommand, browserLogin } from "../plus4u-login.mjs";
import { httpGet, makeJwt } from "./helpers.mjs";

const nowS = () => Math.floor(Date.now() / 1000);
const idToken = (claims = {}) => makeJwt({ iss: CONFIG.uri, aud: CONFIG.clientId, exp: nowS() + 3600, uuidentity: "1-2345-1", ...claims });

function provider({ meta = {}, response } = {}) {
  const calls = [];
  const httpJson = async (url, body) => {
    calls.push({ url, body });
    if (url === `${CONFIG.uri}/.well-known/openid-configuration`) {
      return {
        issuer: CONFIG.uri,
        authorization_endpoint: "https://idp.example/authorize",
        token_endpoint: "https://idp.example/token",
        code_challenge_methods_supported: ["S256"],
        ...meta,
      };
    }
    if (url === "https://idp.example/token") return response ?? { id_token: idToken(), expires_in: 3600 };
    throw new Error(`unexpected request to ${url}`);
  };
  return { calls, httpJson };
}

function signingBrowser(query = (state) => `code=the-code&state=${state}`) {
  const urls = [];
  const browser = async (url) => {
    urls.push(url);
    const auth = new URL(url);
    const { port } = new URL(auth.searchParams.get("redirect_uri"));
    await httpGet("127.0.0.1", port, `/?${query(auth.searchParams.get("state"))}`);
  };
  browser.urls = urls;
  return browser;
}

function captureStderr(t) {
  const lines = [];
  const original = fs.writeSync;
  t.mock.method(fs, "writeSync", (fd, data, ...rest) => {
    if (fd === 2) {
      lines.push(String(data));
      return Buffer.byteLength(String(data));
    }
    return original.call(fs, fd, data, ...rest);
  });
  return lines;
}

test("browser commands per platform", () => {
  const url = "https://idp.example/authorize?a=1&b=2";
  assert.deepEqual(browserCommand(url, "win32", { SystemRoot: "D:\\Win" }),
    ["D:\\Win\\System32\\rundll32.exe", ["url.dll,FileProtocolHandler", url]]);
  assert.deepEqual(browserCommand(url, "darwin", {}), ["/usr/bin/open", [url]]);
  assert.deepEqual(browserCommand(url, "linux", { DISPLAY: ":0" }), ["xdg-open", [url]]);
  assert.deepEqual(browserCommand(url, "linux", { WAYLAND_DISPLAY: "wayland-0" }), ["xdg-open", [url]]);
  assert.equal(browserCommand(url, "linux", {}), null);
});

test("the authorization request carries the client, redirect, state and PKCE", async (t) => {
  captureStderr(t);
  const { httpJson } = provider();
  const browser = signingBrowser();
  await browserLogin({}, { httpJson, browser });
  const auth = new URL(browser.urls[0]);
  assert.equal(`${auth.origin}${auth.pathname}`, "https://idp.example/authorize");
  const p = auth.searchParams;
  assert.equal(p.get("client_id"), CONFIG.clientId);
  assert.match(p.get("redirect_uri"), /^http:\/\/localhost:\d+$/);
  assert.equal(p.get("response_type"), "code");
  assert.equal(p.get("scope"), CONFIG.scope);
  assert.match(p.get("state"), /^[0-9a-f]{32}$/);
  assert.match(p.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  assert.equal(p.get("code_challenge_method"), "S256");
});

test("an authorization endpoint may already have a query", async (t) => {
  captureStderr(t);
  const { httpJson } = provider({ meta: { authorization_endpoint: "https://idp.example/authorize?tenant=1" } });
  const browser = signingBrowser();
  await browserLogin({}, { httpJson, browser });
  assert.match(browser.urls[0], /^https:\/\/idp\.example\/authorize\?tenant=1&client_id=/);
});

test("the code is exchanged with the verifier that matches the challenge", async (t) => {
  captureStderr(t);
  const { httpJson, calls } = provider();
  const browser = signingBrowser();
  const result = await browserLogin({}, { httpJson, browser });
  const grant = calls.find((c) => c.url === "https://idp.example/token").body;
  const auth = new URL(browser.urls[0]).searchParams;
  assert.equal(grant.grant_type, "authorization_code");
  assert.equal(grant.code, "the-code");
  assert.equal(grant.client_id, CONFIG.clientId);
  assert.equal(grant.client_secret, CONFIG.clientSecret);
  assert.equal(grant.redirect_uri, auth.get("redirect_uri"));
  const crypto = await import("node:crypto");
  assert.equal(crypto.createHash("sha256").update(grant.code_verifier).digest("base64url"), auth.get("code_challenge"));
  assert.match(result.token, /^[^.]+\.[^.]+\.sig$/);
});

test("each sign-in uses a fresh verifier and state", async (t) => {
  captureStderr(t);
  const first = provider();
  const second = provider();
  const b1 = signingBrowser();
  const b2 = signingBrowser();
  await browserLogin({}, { httpJson: first.httpJson, browser: b1 });
  await browserLogin({}, { httpJson: second.httpJson, browser: b2 });
  const v = (calls) => calls.find((c) => c.body).body.code_verifier;
  assert.notEqual(v(first.calls), v(second.calls));
  assert.notEqual(new URL(b1.urls[0]).searchParams.get("state"), new URL(b2.urls[0]).searchParams.get("state"));
});

test("missing PKCE support stops before the browser and the exchange", async (t) => {
  captureStderr(t);
  for (const methods of [undefined, ["plain"], "S256"]) {
    const { httpJson, calls } = provider({ meta: { code_challenge_methods_supported: methods } });
    const browser = signingBrowser();
    await assert.rejects(browserLogin({}, { httpJson, browser }), /must advertise PKCE S256/);
    assert.equal(browser.urls.length, 0);
    assert.equal(calls.length, 1);
  }
});

test("metadata of another issuer is refused before the browser opens", async (t) => {
  captureStderr(t);
  const { httpJson } = provider({ meta: { issuer: "https://evil.example" } });
  const browser = signingBrowser();
  await assert.rejects(browserLogin({}, { httpJson, browser }), /another issuer/);
  assert.equal(browser.urls.length, 0);
});

test("the expiry is the earlier of exp and expires_in", async (t) => {
  captureStderr(t);
  const exp = nowS() + 7200;
  const { httpJson } = provider({ response: { id_token: idToken({ exp }), expires_in: 1800 } });
  const before = Date.now();
  const result = await browserLogin({}, { httpJson, browser: signingBrowser() });
  assert.ok(Math.abs(result.expiresAt.getTime() - (before + 1800000)) < 5000);
  const later = provider({ response: { id_token: idToken({ exp: nowS() + 900 }), expires_in: 3600 } });
  const second = await browserLogin({}, { httpJson: later.httpJson, browser: signingBrowser() });
  assert.ok(Math.abs(second.expiresAt.getTime() - (nowS() + 900) * 1000) < 5000);
});

test("a short-lived or expired token is refused", async (t) => {
  captureStderr(t);
  for (const [response, message] of [
    [{ id_token: idToken({ exp: nowS() + 120 }) }, /less than five minutes/],
    [{ id_token: idToken({ exp: nowS() - 10 }) }, /already expired/],
  ]) {
    const { httpJson } = provider({ response });
    await assert.rejects(browserLogin({}, { httpJson, browser: signingBrowser() }), message);
  }
});

test("an ID token needs a numeric exp, even with expires_in", async (t) => {
  captureStderr(t);
  for (const exp of [undefined, "9999999999", true]) {
    const { httpJson } = provider({ response: { id_token: idToken({ exp }), expires_in: 3600 } });
    await assert.rejects(browserLogin({}, { httpJson, browser: signingBrowser() }), /numeric exp claim/);
  }
});

test("an access token can rely on expires_in or the one-hour default", async (t) => {
  captureStderr(t);
  const a = provider({ response: { access_token: makeJwt({ uuidentity: "x" }), expires_in: 1200 } });
  const r1 = await browserLogin({}, { httpJson: a.httpJson, browser: signingBrowser() });
  assert.ok(Math.abs(r1.expiresAt.getTime() - (Date.now() + 1200000)) < 5000);
  const b = provider({ response: { access_token: makeJwt({ iss: "https://elsewhere", aud: "other" }) } });
  const r2 = await browserLogin({}, { httpJson: b.httpJson, browser: signingBrowser() });
  assert.ok(Math.abs(r2.expiresAt.getTime() - (Date.now() + 3600000)) < 5000);
});

test("an ID token of another issuer or client is rejected", async (t) => {
  captureStderr(t);
  for (const [claims, message] of [
    [{ iss: "https://evil.example" }, /another issuer than PLUS4U_OIDC_URI/],
    [{ iss: undefined }, /another issuer/],
    [{ aud: "someone-else" }, /another client than PLUS4U_OIDC_CLIENT_ID/],
    [{ aud: ["someone-else"] }, /another client/],
  ]) {
    const { httpJson } = provider({ response: { id_token: idToken(claims) } });
    await assert.rejects(browserLogin({}, { httpJson, browser: signingBrowser() }), message);
  }
});

test("issuer and audience forms that are accepted", async (t) => {
  captureStderr(t);
  for (const claims of [{ iss: `${CONFIG.uri}/` }, { aud: [CONFIG.clientId, "other"] }]) {
    const { httpJson } = provider({ response: { id_token: idToken(claims) } });
    await browserLogin({}, { httpJson, browser: signingBrowser() });
  }
});

test("unusable token responses are rejected", async (t) => {
  captureStderr(t);
  for (const response of [{}, { id_token: "" }, { id_token: 5 }, { id_token: "not.a jwt.x" }]) {
    const { httpJson } = provider({ response });
    await assert.rejects(browserLogin({}, { httpJson, browser: signingBrowser() }), LoginError, JSON.stringify(response));
  }
});

test("messages name the identity but never hold the token", async (t) => {
  const lines = captureStderr(t);
  const token = idToken({ uuidentity: "1-2345-1\u0007\n" });
  const { httpJson } = provider({ response: { id_token: token } });
  await browserLogin({}, { httpJson, browser: signingBrowser() });
  const text = lines.join("");
  assert.match(text, /Signed in as 1-2345-1, token valid until \d{4}-\d\d-\d\dT[\d:.]+Z\./);
  assert.ok(!text.includes(token.split(".")[1]));
  assert.match(text, /If no browser opened, open this URL:/);
});

test("a provider error stops the sign-in", async (t) => {
  captureStderr(t);
  const { httpJson, calls } = provider();
  const browser = signingBrowser((state) => `error=access_denied&state=${state}`);
  await assert.rejects(browserLogin({}, { httpJson, browser }), /Sign-in failed: access_denied/);
  assert.equal(calls.length, 1);
});

test("an unfinished sign-in times out", async (t) => {
  captureStderr(t);
  const { httpJson } = provider();
  const started = Date.now();
  await assert.rejects(browserLogin({ timeoutS: 0.3 }, { httpJson, browser: async () => {} }), /Browser login timed out/);
  assert.ok(Date.now() - started < 3000);
});

test("a very long timeout is accepted", async (t) => {
  captureStderr(t);
  const { httpJson } = provider();
  await browserLogin({ timeoutS: 10 ** 9 }, { httpJson, browser: signingBrowser() });
});

test("openBrowser false never calls the browser", async (t) => {
  captureStderr(t);
  const { httpJson } = provider();
  let called = false;
  await assert.rejects(browserLogin({ openBrowser: false, timeoutS: 0.2 }, { httpJson, browser: async () => { called = true; } }), /timed out/);
  assert.equal(called, false);
});
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `node --test test/signin.test.mjs`
Expected: FAIL, `does not provide an export named 'browserCommand'`.

- [ ] **Step 3: Append the browser and sign-in section to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// Browser and sign-in
// --------------------------------------------------------------------------------------

/** The command that opens url, or null where no browser can be opened. Windows uses an
 *  absolute path, never PATH or a shell. On Linux and other Unixes a browser can only
 *  be opened inside a graphical session. */
export function browserCommand(url, platform = process.platform, env = process.env) {
  if (platform === "win32") {
    return [path.win32.join(env.SystemRoot || "C:\\Windows", "System32", "rundll32.exe"), ["url.dll,FileProtocolHandler", url]];
  }
  if (platform === "darwin") return ["/usr/bin/open", [url]];
  if (!(env.DISPLAY || env.WAYLAND_DISPLAY)) return null;
  return ["xdg-open", [url]];
}

/** The launcher gets null streams, so neither it nor the browser can hold or write into
 *  the caller's pipes. It is not awaited beyond its start. */
export function openBrowserQuietly([file, args]) {
  const unavailable = (err) => eprint(`Browser launcher unavailable (${err?.code || err?.name || "error"}); open the sign-in URL above.`);
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(file, args, { stdio: "ignore", windowsHide: true, detached: true });
    } catch (err) {
      unavailable(err);
      resolve();
      return;
    }
    child.once("spawn", () => {
      child.unref();
      resolve();
    });
    child.once("error", (err) => {
      unavailable(err);
      resolve();
    });
  });
}

async function defaultBrowser(url) {
  const command = browserCommand(url);
  if (command) await openBrowserQuietly(command);
}

export function requireRemainingLifetime(expiresAt) {
  if (Number(expiresAt) - Date.now() <= TOKEN_BUFFER_MS) {
    throw new LoginError("The token has less than five minutes of usable lifetime remaining");
  }
}

/** Waits for the callback; setTimeout cannot wait longer than 2^31-1 ms at once. */
function waitForCallback(cb, timeoutMs) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    let timer;
    const arm = () => {
      const left = deadline - Date.now();
      if (left <= 0) {
        reject(new LoginError("Browser login timed out"));
        return;
      }
      timer = setTimeout(arm, Math.min(left, 2 ** 31 - 1));
    };
    cb.promise.then(() => {
      clearTimeout(timer);
      resolve();
    });
    arm();
  });
}

/** Interactive sign-in. Resolves {token, expiresAt: Date}. */
export async function browserLogin({ openBrowser = true, timeoutS = 300 } = {}, deps = {}) {
  const request = deps.httpJson ?? httpJson;
  const meta = await getMetadata(deps);
  // PKCE (RFC 7636, S256): the client secret is public, so without it anyone who sees the
  // authorization code could redeem it.
  const methods = meta.code_challenge_methods_supported;
  if (!Array.isArray(methods) || !methods.includes("S256")) throw new LoginError("OIDC provider must advertise PKCE S256");
  const verifier = crypto.randomBytes(64).toString("base64url");
  const state = crypto.randomBytes(16).toString("hex");
  const { port, cb, servers } = await startCallback(state);
  const redirectUri = `http://localhost:${port}`;
  let code;
  try {
    const query = new URLSearchParams({
      client_id: CONFIG.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: CONFIG.scope,
      state,
      code_challenge: crypto.createHash("sha256").update(verifier, "ascii").digest("base64url"),
      code_challenge_method: "S256",
    });
    const endpoint = meta.authorization_endpoint; // may already carry a query (RFC 6749, 3.1)
    const authUrl = `${endpoint}${endpoint.includes("?") ? "&" : "?"}${query}`;
    eprint("Sign in to Plus4U in the browser. If no browser opened, open this URL:");
    eprint(authUrl);
    if (openBrowser) await (deps.browser ?? defaultBrowser)(authUrl);
    await waitForCallback(cb, timeoutS * 1000);
    if (cb.error || !cb.code) throw new LoginError(cb.error || "No authorization code received");
    code = cb.code;
  } finally {
    stopCallback(servers);
  }

  const response = await request(meta.token_endpoint, {
    grant_type: "authorization_code",
    code,
    client_id: CONFIG.clientId,
    client_secret: CONFIG.clientSecret,
    scope: CONFIG.scope,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  }, { ca: deps.ca });
  const token = response.id_token || response.access_token;
  if (typeof token !== "string" || !token) throw new LoginError("Authentication failed - no token in the token response");
  const claims = jwtClaims(token);
  if (response.id_token) {
    // An id_token must name its issuer and the client it was issued for (OpenID Connect
    // Core 3.1.3.7). An access_token used as a fallback carries no such guarantee.
    const { iss, aud } = claims;
    if (typeof iss !== "string" || iss.replace(/\/+$/, "") !== CONFIG.uri) {
      throw new LoginError("The token was issued by another issuer than PLUS4U_OIDC_URI");
    }
    if (aud !== CONFIG.clientId && !(Array.isArray(aud) && aud.includes(CONFIG.clientId))) {
      throw new LoginError("The token was issued for another client than PLUS4U_OIDC_CLIENT_ID");
    }
    if (typeof claims.exp !== "number") throw new LoginError("The ID token must contain a numeric exp claim");
  }
  const now = Date.now();
  // The earliest of the known expiries: expires_in may describe the access token, not the id_token.
  const candidates = [];
  if (typeof response.expires_in === "number") candidates.push(now + response.expires_in * 1000);
  if (typeof claims.exp === "number") candidates.push(claims.exp * 1000);
  const expiry = candidates.length ? Math.min(...candidates) : now + DEFAULT_TOKEN_EXPIRY_MS;
  if (!Number.isFinite(expiry) || Math.abs(expiry) > 8.64e15) throw new LoginError("The token has an invalid expiry");
  if (expiry <= now) throw new LoginError("Received an already expired token");
  requireRemainingLifetime(expiry);
  eprint(`Signed in as ${printable(String(claims.uuidentity))}, token valid until ${iso(expiry)}.`);
  return { token, expiresAt: new Date(expiry) };
}
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `node --test test/signin.test.mjs`
Expected: PASS, 19 tests.

- [ ] **Step 5: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/signin.test.mjs
git commit -m "Node.js variant: browser launch and sign-in flow

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: getToken, CLI and entry point

**Files:**
- Modify: `nodejs/plus4u-login.mjs` (append after the sign-in section)
- Create: `nodejs/test/driver.mjs`, `nodejs/test/cli.test.mjs`

**Interfaces:**
- Consumes: everything from Tasks 1–6.
- Produces:
  - `getToken(opts?: { force = false, useCache = true, openBrowser = true, timeoutS = 300 }, deps?: { login?, service?, store?, httpJson?, ca?, browser? }): Promise<string>`
  - `parseCli(argv: string[]): { version?: boolean, help?: boolean } | { command, force, noCache, noBrowser, timeoutS }` (throws on usage errors)
  - `main(argv?: string[], deps?): Promise<number>` (the exit code)
  - `runCli(argv?: string[], deps?): Promise<never>` (installs `SIGINT`, warns about `NODE_OPTIONS`, exits)

- [ ] **Step 1: Write `nodejs/test/driver.mjs`**

```js
// Runs runCli() in a child process with the browser sign-in faked.
// Usage: node driver.mjs <mode> <cli args...>
//   plain: the fake sign-in returns a token immediately.
//   noisy: it also starts a launcher through the real openBrowserQuietly(): the launcher
//          prints junk and leaves a child that lingers for 20 s.
//   hang:  the sign-in never finishes (for Ctrl+C).
// The test service name comes from PLUS4U_LOGIN_TEST_SERVICE.
import { eprint, openBrowserQuietly, runCli } from "../plus4u-login.mjs";
import { makeJwt } from "./helpers.mjs";

const [mode, ...args] = process.argv.slice(2);
const JUNK = "console.log('JUNK OUT'); console.error('JUNK ERR');"
  + " require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], { stdio: 'inherit' });";

async function fakeLogin() {
  eprint("FAKE-LOGIN");
  if (mode === "noisy") await openBrowserQuietly([process.execPath, ["-e", JUNK]]);
  if (mode === "hang") {
    eprint("WAITING");
    setInterval(() => {}, 1000);
    await new Promise(() => {});
  }
  const expiresAt = new Date(Date.now() + 3600 * 1000);
  return { token: makeJwt({ uuidentity: "1-2345-1", exp: Math.floor(expiresAt / 1000) }), expiresAt };
}

await runCli(args, { login: fakeLogin, service: process.env.PLUS4U_LOGIN_TEST_SERVICE });
```

- [ ] **Step 2: Write the failing tests `nodejs/test/cli.test.mjs`**

```js
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { VERSION, getToken, openStore, parseCli, readCache } from "../plus4u-login.mjs";
import { DRIVER, makeJwt, memoryStore, runNode, testService } from "./helpers.mjs";

const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

function fakeLogin(counter) {
  return async () => {
    counter.calls += 1;
    const expiresAt = new Date(Date.now() + 3600 * 1000);
    return { token: makeJwt({ uuidentity: "1-2345-1", n: counter.calls }), expiresAt };
  };
}

function quiet(t) {
  const original = fs.writeSync;
  t.mock.method(fs, "writeSync", (fd, data, ...rest) => (fd === 2 ? String(data).length : original.call(fs, fd, data, ...rest)));
}

describe("getToken", () => {
  test("cache hit, force and useCache false", async (t) => {
    quiet(t);
    const counter = { calls: 0 };
    const store = memoryStore();
    const deps = { store, login: fakeLogin(counter) };
    const first = await getToken({}, deps);
    assert.equal(counter.calls, 1);
    assert.equal(readCache(store).token, first);
    assert.equal(await getToken({}, deps), first);
    assert.equal(counter.calls, 1);
    const forced = await getToken({ force: true }, deps);
    assert.equal(counter.calls, 2);
    assert.notEqual(forced, first);
    const uncached = await getToken({ useCache: false }, deps);
    assert.equal(counter.calls, 3);
    assert.equal(readCache(store).token, forced);
    assert.notEqual(uncached, forced);
  });

  test("signs in without a store and warns", async (t) => {
    const lines = [];
    t.mock.method(fs, "writeSync", (fd, data) => { lines.push(String(data)); return String(data).length; });
    const counter = { calls: 0 };
    await getToken({}, { store: null, login: fakeLogin(counter) });
    assert.equal(counter.calls, 1);
    assert.match(lines.join(""), /Warning: no OS secret store found; the token is not cached\./);
  });

  test("the token is returned when the store refuses to read and write", async (t) => {
    quiet(t);
    const store = { name: "locked", read() { throw new Error("locked"); }, write() { throw new Error("locked"); }, delete() {} };
    const token = await getToken({}, { store, login: fakeLogin({ calls: 0 }) });
    assert.match(token, JWT_RE);
  });

  test("a sign-in result with too little lifetime left is refused", async (t) => {
    quiet(t);
    const login = async () => ({ token: makeJwt({}), expiresAt: new Date(Date.now() + 60000) });
    await assert.rejects(getToken({}, { store: memoryStore(), login }), /less than five minutes/);
  });
});

describe("parseCli", () => {
  test("token options and defaults", () => {
    assert.deepEqual(parseCli(["token"]), { command: "token", force: false, noCache: false, noBrowser: false, timeoutS: 300 });
    assert.deepEqual(parseCli(["token", "--force", "--no-cache", "--no-browser", "--timeout", "5"]),
      { command: "token", force: true, noCache: true, noBrowser: true, timeoutS: 5 });
    assert.equal(parseCli(["status"]).command, "status");
    assert.equal(parseCli(["--version"]).version, true);
  });

  test("usage errors throw", () => {
    for (const argv of [[], ["nope"], ["token", "extra"], ["token", "--timeout", "0"], ["token", "--timeout", "-1"],
      ["token", "--timeout", "1.5"], ["token", "--timeout", "x"], ["token", "--bogus"], ["status", "--force"]]) {
      assert.throws(() => parseCli(argv), undefined, argv.join(" "));
    }
  });
});

describe("CLI", () => {
  const service = testService();
  const env = { PLUS4U_LOGIN_TEST_SERVICE: service };
  const hasStore = openStore(service) !== null;
  after(() => { try { openStore(service)?.delete(); } catch { /* best effort */ } });

  test("token to a pipe", async () => {
    const result = await runNode([DRIVER, "plain", "token", "--no-cache"], { env });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, JWT_RE);
    assert.match(result.stderr, /FAKE-LOGIN/);
  });

  test("a launcher never touches the caller's pipes", async () => {
    const started = Date.now();
    const result = await runNode([DRIVER, "noisy", "token", "--no-cache"], { env, timeoutMs: 15000 });
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, JWT_RE);
    assert.doesNotMatch(result.stdout + result.stderr, /JUNK/);
    assert.ok(Date.now() - started < 10000, "a lingering launcher child held the pipes");
  });

  test("token refuses a file", async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "p4u-")), "out.txt");
    const fd = fs.openSync(file, "w");
    try {
      const result = await runNode([DRIVER, "plain", "token", "--no-cache"], { env, stdio: ["ignore", fd, "pipe"] });
      assert.equal(result.code, 2);
      assert.match(result.stderr, /Refusing to write the token: stdout must be a pipe/);
      assert.doesNotMatch(result.stderr, /FAKE-LOGIN/);
    } finally {
      fs.closeSync(fd);
    }
    assert.equal(fs.readFileSync(file, "utf8"), "");
  });

  test("token refuses a process without stdout", async () => {
    const result = await runNode([DRIVER, "plain", "token", "--no-cache"], { env, stdio: ["ignore", "ignore", "pipe"] });
    assert.equal(result.code, 2);
  });

  test("messages are dropped without stderr, stdout holds only the token", async () => {
    const result = await runNode([DRIVER, "plain", "token", "--no-cache"], { env, stdio: ["ignore", "pipe", "ignore"] });
    assert.equal(result.code, 0);
    assert.match(result.stdout, JWT_RE);
  });

  test("a closed stderr does not stop the sign-in", async () => {
    const child = spawn(process.execPath, [DRIVER, "plain", "token", "--no-cache"], {
      stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env },
    });
    child.stderr.destroy();
    const out = [];
    child.stdout.on("data", (c) => out.push(c));
    const code = await new Promise((resolve) => child.on("close", resolve));
    assert.equal(code, 0);
    assert.match(Buffer.concat(out).toString(), JWT_RE);
  });

  test("--version prints the version", async () => {
    const result = await runNode([DRIVER, "plain", "--version"], { env });
    assert.equal(result.code, 0);
    assert.equal(result.stdout, `plus4u-login-node ${VERSION}\n`);
  });

  test("usage errors exit with 2", async () => {
    for (const args of [["token", "--timeout", "0"], ["bogus"], []]) {
      const result = await runNode([DRIVER, "plain", ...args], { env });
      assert.equal(result.code, 2, args.join(" "));
      assert.match(result.stderr, /usage: plus4u-login-node/);
    }
  });

  test("status and logout", { skip: !hasStore && "no OS secret store" }, async () => {
    const empty = await runNode([DRIVER, "plain", "status"], { env });
    assert.equal(empty.code, 1);
    assert.equal(JSON.parse(empty.stdout).authenticated, false);
    const signIn = await runNode([DRIVER, "plain", "token"], { env });
    assert.equal(signIn.code, 0, signIn.stderr);
    const status = await runNode([DRIVER, "plain", "status"], { env });
    assert.equal(status.code, 0);
    const info = JSON.parse(status.stdout);
    assert.equal(info.authenticated, true);
    assert.equal(info.uuIdentity, "1-2345-1");
    assert.match(info.expiresAt, /Z$/);
    assert.equal(typeof info.store, "string");
    assert.ok(!status.stdout.includes(signIn.stdout));
    const cached = await runNode([DRIVER, "plain", "token"], { env });
    assert.equal(cached.stdout, signIn.stdout);
    assert.doesNotMatch(cached.stderr, /FAKE-LOGIN/);
    const logout = await runNode([DRIVER, "plain", "logout"], { env });
    assert.equal(logout.code, 0);
    assert.match(logout.stderr, /Cached token removed/);
    assert.equal((await runNode([DRIVER, "plain", "status"], { env })).code, 1);
  });

  test("logout reports an unavailable store", { skip: hasStore && "a store is available" }, async () => {
    const result = await runNode([DRIVER, "plain", "logout"], { env });
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Cannot confirm token removal: OS secret store unavailable/);
  });

  test("Ctrl+C exits with 130", { skip: process.platform === "win32" && "no SIGINT delivery to a child on Windows" }, async () => {
    const child = spawn(process.execPath, [DRIVER, "hang", "token", "--no-cache"], {
      stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env },
    });
    const err = [];
    child.stderr.on("data", (c) => {
      err.push(c);
      if (Buffer.concat(err).toString().includes("WAITING")) child.kill("SIGINT");
    });
    const code = await new Promise((resolve) => child.on("close", resolve));
    assert.equal(code, 130);
    assert.match(Buffer.concat(err).toString(), /Cancelled/);
  });

  test("NODE_OPTIONS triggers a warning", async () => {
    const result = await runNode([DRIVER, "plain", "--version"], { env: { ...env, NODE_OPTIONS: "--no-warnings" } });
    assert.match(result.stderr, /Warning: NODE_OPTIONS is set; it can change how this tool runs\./);
  });
});
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `node --test test/cli.test.mjs`
Expected: FAIL, `does not provide an export named 'getToken'`.

- [ ] **Step 4: Append the public API and CLI to `nodejs/plus4u-login.mjs`**

```js
// --------------------------------------------------------------------------------------
// Public API
// --------------------------------------------------------------------------------------

function storeFor(deps) {
  return deps.store !== undefined ? deps.store : openStore(deps.service ?? SERVICE);
}

/** A Plus4U token valid for at least 5 more minutes: from the OS cache, or by signing in.
 *  Rejects with LoginError when no token can be obtained. */
export async function getToken({ force = false, useCache = true, openBrowser = true, timeoutS = 300 } = {}, deps = {}) {
  const store = useCache ? storeFor(deps) : null;
  if (useCache && !store) {
    const hint = usesSecretTool() ? " Install secret-tool to cache it." : "";
    eprint(`Warning: no OS secret store found; the token is not cached.${hint}`);
  }
  if (store && !force) {
    const cached = readCache(store);
    if (cached) return cached.token;
  }
  const login = deps.login ?? browserLogin;
  const result = await login({ openBrowser, timeoutS }, deps);
  if (store) writeCache(store, result.token, result.expiresAt);
  requireRemainingLifetime(result.expiresAt); // the store may have waited for an unlock prompt
  return result.token;
}

// --------------------------------------------------------------------------------------
// Command line
// --------------------------------------------------------------------------------------

const USAGE = `usage: plus4u-login-node {token,status,logout} [options]

  token  [--force] [--no-cache] [--no-browser] [--timeout SECONDS]
         write a valid token to stdout (pipe only); signs in if needed
  status show the cached sign-in (never prints the token)
  logout remove the cached token
  --version`;

export function parseCli(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      force: { type: "boolean" },
      "no-cache": { type: "boolean" },
      "no-browser": { type: "boolean" },
      timeout: { type: "string" },
      version: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.version || values.help) return { version: Boolean(values.version), help: Boolean(values.help) };
  const command = positionals[0];
  if (positionals.length !== 1 || !["token", "status", "logout"].includes(command)) {
    throw new Error("expected exactly one command: token, status or logout");
  }
  const tokenOptions = ["force", "no-cache", "no-browser", "timeout"].filter((k) => values[k] !== undefined);
  if (command !== "token" && tokenOptions.length) throw new Error(`--${tokenOptions[0]} applies only to token`);
  let timeoutS = 300;
  if (values.timeout !== undefined) {
    if (!/^[0-9]+$/.test(values.timeout) || Number(values.timeout) <= 0) {
      throw new Error("--timeout must be a positive number of seconds");
    }
    timeoutS = Number(values.timeout);
  }
  return { command, force: Boolean(values.force), noCache: Boolean(values["no-cache"]), noBrowser: Boolean(values["no-browser"]), timeoutS };
}

async function cmdToken(args, deps) {
  if (!stdoutIsPipe()) {
    eprint("Refusing to write the token: stdout must be a pipe read by your application, not a terminal "
      + "or a file. Use e.g. TOKEN=$(node plus4u-login.mjs token), or call getToken() from Node.js.");
    return 2;
  }
  const token = await getToken({
    force: args.force, useCache: !args.noCache, openBrowser: !args.noBrowser, timeoutS: args.timeoutS,
  }, deps);
  writeAllSync(1, token);
  return 0;
}

function cmdStatus(deps) {
  const store = storeFor(deps);
  const cached = store ? readCache(store) : null;
  const info = {
    authenticated: Boolean(cached),
    uuIdentity: cached ? cached.uuIdentity : null,
    expiresAt: cached ? iso(cached.expiresAt) : null,
    store: store ? store.name : null,
  };
  writeAllSync(1, `${JSON.stringify(info, null, 2)}\n`);
  return cached ? 0 : 1;
}

function cmdLogout(deps) {
  const store = storeFor(deps);
  if (!store) throw new LoginError("Cannot confirm token removal: OS secret store unavailable");
  store.delete();
  eprint("Cached token removed");
  return 0;
}

/** Runs one command and resolves its exit code. deps are for tests only. */
export async function main(argv = process.argv.slice(2), deps = {}) {
  let args;
  try {
    args = parseCli(argv);
  } catch (err) {
    eprint(`plus4u-login-node: error: ${errorText(err)}`);
    eprint(USAGE);
    return 2;
  }
  try {
    if (args.version) {
      writeAllSync(1, `plus4u-login-node ${VERSION}\n`);
      return 0;
    }
    if (args.help) {
      writeAllSync(1, `${USAGE}\n`);
      return 0;
    }
    if (args.command === "token") return await cmdToken(args, deps);
    if (args.command === "status") return cmdStatus(deps);
    return cmdLogout(deps);
  } catch (err) {
    eprint(err instanceof LoginError ? `Error: ${err.message}` : `Error: ${err?.name ?? "Error"}: ${errorText(err)}`);
    return 1;
  }
}

/** The command-line entry point: Ctrl+C handling, the NODE_OPTIONS warning, the exit code. */
export async function runCli(argv = process.argv.slice(2), deps = {}) {
  process.on("SIGINT", () => {
    eprint("Cancelled");
    process.exit(130); // also closes the callback sockets
  });
  if (process.env.NODE_OPTIONS) eprint("Warning: NODE_OPTIONS is set; it can change how this tool runs.");
  process.exit(await main(argv, deps));
}

function isEntryPoint() {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

// No top-level await: require() of an ES module (Node.js 22.12+) refuses modules that use it.
if (isEntryPoint()) runCli();
```

- [ ] **Step 5: Run the CLI tests to verify they pass**

Run: `node --test test/cli.test.mjs`
Expected: PASS. On Windows "Ctrl+C exits with 130" is skipped, and so is one of "status and logout" / "logout reports an unavailable store", depending on whether a store is available.

- [ ] **Step 6: Run the whole suite and the lint**

Run: `npm test && npm run lint`
Expected: every test file passes, `node --check` prints nothing.

- [ ] **Step 7: Commit**

```bash
git add nodejs/plus4u-login.mjs nodejs/test/driver.mjs nodejs/test/cli.test.mjs
git commit -m "Node.js variant: getToken, command line and entry point

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 8: CI jobs

**Files:**
- Modify: `.github/workflows/tests.yml` (append a `node` job after the `test` job)

**Interfaces:**
- Consumes: `npm test`, `npm run lint` (Task 7), `PLUS4U_TEST_EXPECT_STORE`, `PLUS4U_TEST_SKIP_NETWORK` (Tasks 2, 4), `PLUS4U_TEST_PYTHON` (Task 3).

- [ ] **Step 1: Append the job to `.github/workflows/tests.yml`**

```yaml

  node:
    name: Node.js, ${{ matrix.name }}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        include:
          - name: Windows, Credential Manager
            os: windows-latest
            node: "24"
            store: windows
            interop: true
          # The minimum Node.js version: tls.getCACertificates() exists from 22.15.
          - name: Windows, Credential Manager, Node.js 22.15
            os: windows-latest
            node: "22.15.0"
            store: windows
            interop: false
          # No interop on macOS: the keychain would ask before one tool reads the other's item.
          - name: macOS, Keychain
            os: macos-latest
            node: "24"
            store: macos
            interop: false
          - name: Linux, Secret Service
            os: ubuntu-latest
            node: "24"
            store: secret-tool
            interop: true
          - name: Linux, no secret store, Node.js 22.15
            os: ubuntu-22.04
            node: "22.15.0"
            store: none
            interop: false
    defaults:
      run:
        working-directory: nodejs
    env:
      PLUS4U_TEST_EXPECT_STORE: ${{ matrix.store }}
      # Only one job contacts uuidentity.plus4u.net, so an outage there fails one job, not five.
      PLUS4U_TEST_SKIP_NETWORK: ${{ matrix.store != 'secret-tool' && '1' || '' }}
      # The interop tests run plus4u_login.py against the same store.
      PLUS4U_TEST_PYTHON: ${{ matrix.interop && 'python' || '' }}
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          persist-credentials: false

      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: ${{ matrix.node }}

      - uses: actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1 # v6.3.0
        if: matrix.interop
        with:
          python-version: "3.13"

      - run: npm run lint

      - name: Prepare a temporary keychain
        if: matrix.store == 'macos'
        run: |
          security create-keychain -p ci-pass ci.keychain
          security list-keychains -d user -s ci.keychain
          security default-keychain -d user -s ci.keychain
          security unlock-keychain -p ci-pass ci.keychain
          security set-keychain-settings -t 3600 ci.keychain

      - name: Install Secret Service
        if: matrix.store == 'secret-tool'
        run: |
          sudo apt-get update
          sudo apt-get install -y --no-install-recommends gnome-keyring libsecret-tools dbus

      - name: Make sure no secret store is available
        if: matrix.store == 'none'
        run: |
          if command -v secret-tool; then sudo apt-get remove -y libsecret-tools; fi

      - name: Run tests with Secret Service
        if: matrix.store == 'secret-tool'
        run: |
          dbus-run-session -- sh -c 'printf ci-pass | gnome-keyring-daemon --unlock --components=secrets >/dev/null && npm test'

      - name: Run tests
        if: matrix.store != 'secret-tool'
        run: npm test
```

- [ ] **Step 2: Check that the job is in place** (repository root)

Run: `node -e "const t=require('fs').readFileSync('.github/workflows/tests.yml','utf8'); if(!/\n  node:\n/.test(t)) process.exit(1); console.log('ok')"`
Expected: `ok`. The real check is the CI run on the pull request.

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/tests.yml
git commit -m "CI: test the Node.js variant on Windows, macOS and Linux

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 9: Documentation and manual verification

**Files:**
- Create: `nodejs/README.md`, `nodejs/CHANGELOG.md`
- Modify: `README.md` (Files table, new section, Token cache note), `CHANGELOG.md` (Unreleased note)

**Interfaces:**
- Consumes: the CLI and API from Task 7, the CI matrix from Task 8.

- [ ] **Step 1: Write `nodejs/README.md`**

````markdown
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
| macOS | 22.15+ | Keychain, through `/usr/bin/security` | The keychain may ask once before one tool reads an item the other tool wrote. |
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
| macOS cache | Through `/usr/bin/security`. An item written by one tool trusts that tool's program, so the keychain may ask once when the other tool reads it. |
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
| `PLUS4U_TEST_PYTHON` | A Python executable. Runs the tests that check the shared cache against `plus4u_login.py`. |
````

- [ ] **Step 2: Write `nodejs/CHANGELOG.md`** (use today's date in `YYYY-MM-DD` form for the release line)

```markdown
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
```

- [ ] **Step 3: Update the root `README.md`**

In the **Files** table, add this row after the `plus4u_login.py` row:

```markdown
| `nodejs/` | The Node.js variant, `plus4u-login.mjs`, with its own README, tests and changelog. It shares the token cache with `plus4u_login.py`. |
```

Add this section directly before `## Using it from your application`:

```markdown
## Node.js variant

[`nodejs/plus4u-login.mjs`](nodejs/README.md) does the same for Node.js 22.15 and
newer, without dependencies: the same commands, options and exit codes, plus
`await getToken()` for Node.js applications. It shares the token cache with this
tool, so one sign-in serves both. See [nodejs/README.md](nodejs/README.md).
```

In `### Token cache`, add this paragraph directly after the paragraph that
starts with `The first call after upgrading signs in again.`:

```markdown
The Node.js variant in `nodejs/` reads and writes the same entry, in the same
format and, on Windows, under the same lock. A change to the format, the chunk
layout or the lock must be made in both tools in the same release.
```

- [ ] **Step 4: Update the root `CHANGELOG.md`**

Insert directly before `## 1.2.0 - 2026-12-06`:

```markdown
## Unreleased

### Added

- **The Node.js variant shares the token cache.** `nodejs/plus4u-login.mjs`
  reads and writes the same entry, format and Windows lock. From now on a change
  to any of them must be made in both tools in the same release.

```

- [ ] **Step 5: Manual verification on Windows** (from `nodejs/`, a real Plus4U account)

```powershell
$py = & ..\.python\python.exe -I ..\plus4u_login.py token
$node = & node .\plus4u-login.mjs token
$node -eq $py
node .\plus4u-login.mjs status
node .\plus4u-login.mjs logout
..\.python\python.exe -I ..\plus4u_login.py status
cmdkey /list | findstr plus4u-login
```

Expected:
- The Python `token` opens the browser and signs in.
- The Node `token` opens no browser, and `$node -eq $py` is `True`.
- Node `status` prints `"authenticated": true` with your uuIdentity and `"store": "Windows Credential Manager"`.
- After the Node `logout`, Python `status` prints `"authenticated": false` (exit code 1), and `cmdkey` lists no `plus4u-login/token` entry.

- [ ] **Step 6: Commit**

```bash
git add nodejs/README.md nodejs/CHANGELOG.md README.md CHANGELOG.md
git commit -m "Document the Node.js variant and the shared cache, release 1.0.0

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

- [ ] **Step 7: Push and open the pull request** (only after the user approves pushing)

```bash
git push -u origin feature/nodejs-variant
gh pr create --title "Add the Node.js variant" --body "$(cat <<'EOF'
Adds nodejs/plus4u-login.mjs, a Node.js port of plus4u_login.py 1.2.0 without
dependencies. It shares the token cache with the Python tool (Windows through a
PowerShell helper, macOS through security, Linux through secret-tool), with tests
on Windows, macOS and Linux, including interop tests against plus4u_login.py.

Spec: docs/superpowers/specs/2026-12-07-nodejs-variant-design.md

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
)"
```
