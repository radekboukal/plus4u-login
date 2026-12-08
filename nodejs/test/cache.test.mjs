import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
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
  "import base64, sys",
  "from datetime import datetime, timedelta, timezone",
  "sys.path.insert(0, sys.argv[1])",
  "import plus4u_login as m",
  "m.KEYRING_SERVICE = sys.argv[2]",
  "store = m.open_store()",
  "mode = sys.argv[3]",
  "if mode == 'read':",
  "    cached = m.read_cache(store)",
  "    sys.stdout.write(cached['token'] if cached else '')",
  "elif mode == 'write':",
  "    m.write_cache(store, sys.argv[4], datetime.now(timezone.utc) + timedelta(hours=1))",
  "elif mode == 'delete':",
  "    store.delete()",
  // The exact bytes of the macOS item, as the Keychain API returns them to this tool.
  "elif mode == 'bytes':",
  "    item, data = store._find(True)",
  "    if item is not None: store.cf.CFRelease(item)",
  "    sys.stdout.write(base64.b64encode(data or b'').decode())",
  // read_cache over the bytes on stdin, decoded as MacKeychainStore.read decodes them.
  "elif mode == 'parse':",
  "    class Raw:",
  "        name = 'bytes'",
  "        def read(self): return sys.stdin.buffer.read().decode('utf-8', 'replace')",
  "    cached = m.read_cache(Raw())",
  "    sys.stdout.write(cached['token'] if cached else '')",
].join("\n");

// On macOS, an item trusts the program that wrote it last, so the keychain asks before
// the other tool reads it; in CI nobody can answer. There each tool writes its own item
// through the real keychain, and the other tool parses the exact stored bytes. Set
// PLUS4U_TEST_KEYCHAIN_DIALOGS when a person can answer the dialogs: the direct
// cross-tool reads then run as on Windows and Linux.
const MACOS = process.platform === "darwin";
const crossReadSkip = MACOS && !process.env.PLUS4U_TEST_KEYCHAIN_DIALOGS
  && "macOS: the keychain asks; set PLUS4U_TEST_KEYCHAIN_DIALOGS to answer it";

describe("interoperability with plus4u_login.py", { skip: !PYTHON && "PLUS4U_TEST_PYTHON not set" }, () => {
  const service = testService();
  const store = openStore(service);
  const pyService = testService(); // the macOS item that only Python writes
  const python = (svc, ...args) => run(PYTHON, ["-I", "-c", PY_SCRIPT, REPO_ROOT, svc, ...args]);
  const pythonParse = (raw) => spawnSync(PYTHON, ["-I", "-c", PY_SCRIPT, REPO_ROOT, service, "parse"],
    { input: Buffer.from(raw, "utf8"), encoding: "utf8", timeout: 60000 });
  const tokens = {
    short: makeJwt({ uuidentity: "1-2345-1" }),
    // Longer than 1280 characters: split into chunks on Windows. Also longer than one
    // command line of "security -i" (4095 bytes), which limited the macOS store of 1.0.0.
    chunked: makeJwt({ uuidentity: "1-2345-1", pad: "x".repeat(3000) }),
  };

  after(async () => {
    try { store?.delete(); } catch { /* best effort */ }
    if (MACOS && PYTHON) await python(pyService, "delete");
  });

  for (const [kind, token] of Object.entries(tokens)) {
    test(`Python reads a ${kind} token that Node cached`, { skip: crossReadSkip }, async () => {
      writeCache(store, token, inMinutes(60));
      const result = await python(service, "read");
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stdout, token);
    });

    test(`Node reads a ${kind} token that Python cached`, { skip: crossReadSkip }, async () => {
      store.delete();
      const result = await python(service, "write", token);
      assert.equal(result.code, 0, result.stderr);
      assert.equal(readCache(store)?.token, token);
    });

    test(`Python reads the keychain bytes of a ${kind} token that Node cached`, { skip: !MACOS && "macOS only" }, () => {
      writeCache(store, token, inMinutes(60));
      const raw = store.read(); // through the Node tool's own keychain helper
      assert.ok(raw, "the Node tool did not cache the token");
      const result = pythonParse(raw);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, token);
    });

    test(`Node reads the keychain bytes of a ${kind} token that Python cached`, { skip: !MACOS && "macOS only" }, async () => {
      assert.equal((await python(pyService, "write", token)).code, 0);
      const result = await python(pyService, "bytes");
      assert.equal(result.code, 0, result.stderr);
      // Decoded as MacKeychainStore.read decodes the helper's base64.
      const raw = Buffer.from(result.stdout, "base64").toString("utf8");
      assert.equal(readCache(memoryStore(raw))?.token, token);
    });
  }
});
