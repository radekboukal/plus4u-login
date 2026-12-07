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
    assert.ok(!result.stderr.includes(result.stdout.trim()), "the token leaked to stderr");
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
    assert.ok(!signIn.stderr.includes(signIn.stdout.trim()), "the token leaked to stderr");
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
    assert.ok(!cached.stderr.includes(cached.stdout.trim()), "the token leaked to stderr");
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
