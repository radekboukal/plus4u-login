import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { after, describe, test } from "node:test";
import { ACCOUNT, CONFIG, asciiJson, openStore, readCache, writeCache } from "../plus4u-login.mjs";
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
    // Longer than 1280 characters: split into chunks on Windows. Also longer than one
    // command line of "security -i" (4095 bytes), which once limited the macOS store.
    chunked: makeJwt({ uuidentity: "1-2345-1", pad: "x".repeat(3000) }),
  };

  // On macOS the keychain asks before one tool reads an item that the other tool created,
  // and in CI nobody answers. So the item is first created empty, with access for any
  // application; each tool then only replaces its data, as with an existing item.
  const fresh = () => {
    store.delete();
    if (process.platform !== "darwin") return;
    const result = spawnSync("/usr/bin/security", ["add-generic-password", "-A", "-s", service, "-a", ACCOUNT, "-w", ""],
      { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  };

  after(() => { try { store?.delete(); } catch { /* best effort */ } });

  for (const [kind, token] of Object.entries(tokens)) {
    test(`Python reads a ${kind} token that Node cached`, async () => {
      fresh();
      writeCache(store, token, inMinutes(60));
      const result = await python("read");
      assert.equal(result.code, 0, result.stderr);
      assert.equal(result.stdout, token);
    });

    test(`Node reads a ${kind} token that Python cached`, async () => {
      fresh();
      const result = await python("write", token);
      assert.equal(result.code, 0, result.stderr);
      assert.equal(readCache(store)?.token, token);
    });
  }
});
