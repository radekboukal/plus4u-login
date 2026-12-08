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
    // Larger than a Windows credential and than a command line of "security -i", which
    // limited the macOS store of version 1.0.0 to about 2000 bytes.
    const value = "x".repeat(5000);
    store.write(value);
    assert.equal(store.read(), value);
  });

  test("a 20 000-byte value roundtrips in the macOS keychain", { skip: process.platform !== "darwin" && "macOS only" }, () => {
    const value = `{"token":"${"y".repeat(20000)}"}`;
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

describe("fake osascript and secret-tool", { skip: isWindows && "needs /bin/sh" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "p4u-fake-"));
  const log = path.join(dir, "log");
  const script = (name, body) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/bin/sh\necho "ARGS $*" >> '${log}'\n${body}\n`, { mode: 0o755 });
    return file;
  };

  // A fake osascript: $5 is the operation. A write keeps its stdin and prints `write`'s
  // status; a read runs `read`, by default the kept bytes as base64; a delete runs `del`.
  const input = `${log}.osascript-in`;
  const fakeKeychain = (name, { write = "0", read = `printf 'status 0 %s\\n' "$(base64 < '${input}' | tr -d '\\n')"`,
    del = "printf 'status 0\\n'" } = {}) => {
    for (const file of [log, input]) fs.rmSync(file, { force: true });
    const osascript = script(`${name}-osascript`, [
      'case "$5" in',
      `  write) cat > '${input}'; printf 'status %s\\n' '${write}';;`,
      `  read) ${read};;`,
      `  delete) ${del};;`,
      "esac",
    ].join("\n"));
    return new MacKeychainStore("plus4u-login-test", osascript);
  };
  const logged = () => fs.readFileSync(log, "utf8");
  const ops = () => [...logged().matchAll(/\} (\w+) plus4u-login-test token$/gm)].map((m) => m[1]);

  test("a long keychain value travels whole on the stdin of osascript, never in argv", () => {
    const value = `{"token":"${"t".repeat(100000)}"}`;
    fakeKeychain("long").write(value);
    assert.equal(fs.readFileSync(input, "utf8"), value);
    assert.match(logged(), /^ARGS -l JavaScript -e ObjC\.import/);
    assert.deepEqual(ops(), ["write"]);
    assert.doesNotMatch(logged(), /tttt/);
  });

  test("a keychain read decodes the data, and a missing item reads as null", () => {
    const value = "{\"a\":\"\\u00e9\"} é";
    const store = fakeKeychain("read");
    store.write(value);
    assert.equal(store.read(), value);
    assert.equal(fakeKeychain("missing", { read: "printf 'status -25300\\n'" }).read(), null);
    assert.throws(() => fakeKeychain("locked", { read: "printf 'status -25308\\n'" }).read(),
      /Keychain read failed \(OSStatus -25308\)/);
  });

  test("a failed keychain write deletes the older entry", () => {
    const store = fakeKeychain("failing", { write: "-25293" });
    assert.throws(() => store.write("value"), /Keychain write failed \(OSStatus -25293\)/);
    assert.deepEqual(ops(), ["write", "delete"]);
  });

  test("a failed keychain write whose cleanup fails too says so", () => {
    const store = fakeKeychain("all-locked", { write: "-25308", del: "printf 'status -25308\\n'" });
    assert.throws(() => store.write("value"), {
      message: "Keychain write failed (OSStatus -25308); "
        + "the older entry could not be deleted (Keychain delete failed (OSStatus -25308))",
    });
    assert.deepEqual(ops(), ["write", "delete"]);
  });

  test("a newer token that the other tool wrote meanwhile is kept", () => {
    // No lock on macOS: plus4u_login.py may write its token right after this write.
    const theirs = Buffer.from("python-token").toString("base64");
    const store = fakeKeychain("concurrent", { read: `printf 'status 0 ${theirs}\\n'` });
    store.write("node-token");
    assert.deepEqual(ops(), ["write"]);
    assert.equal(store.read(), "python-token");
  });

  test("a keychain write that times out does not wait again for a delete", () => {
    fs.rmSync(log, { force: true });
    const osascript = script("osascript-hangs", "cat > /dev/null; exec sleep 10");
    const started = Date.now();
    assert.throws(() => new MacKeychainStore("plus4u-login-test", osascript, 500).write("SECRET-TOKEN-VALUE"),
      (err) => /ETIMEDOUT; the older entry was not deleted$/.test(err.message) && !err.message.includes("SECRET"));
    assert.ok(Date.now() - started < 5000);
    assert.equal(logged().split("\n").filter((line) => line.startsWith("ARGS")).length, 1);
  });

  test("deleting a missing keychain item is fine, another error is not", () => {
    fakeKeychain("del-missing", { del: "printf 'status -25300\\n'" }).delete();
    assert.throws(() => fakeKeychain("del-locked", { del: "printf 'status -25308\\n'" }).delete(),
      /Keychain delete failed \(OSStatus -25308\)/);
  });

  test("osascript output never reaches the error message", () => {
    const value = "SECRET-TOKEN-VALUE";
    for (const body of ["cat >&2; exit 1", "cat; exit 0", "cat > /dev/null; kill -9 $$"]) {
      const osascript = script(`osascript-${body.length}`, body);
      let message = "";
      try {
        new MacKeychainStore("plus4u-login-test", osascript).write(value);
      } catch (err) {
        message = String(err.message);
      }
      assert.match(message, /osascript keychain helper/);
      assert.ok(!message.includes(value));
    }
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

  test("a value that secret-tool would cut is refused and the older entry is cleared", () => {
    // secret-tool store reads at most 8192 bytes of stdin and stores them as if that were all.
    fs.rmSync(log, { force: true });
    const exe = script("st-limit", "cat > /dev/null");
    new SecretToolStore("plus4u-login-test", exe).write("é".repeat(4096)); // exactly 8192 bytes
    assert.match(logged(), /^ARGS store /);
    fs.rmSync(log, { force: true });
    assert.throws(() => new SecretToolStore("plus4u-login-test", exe).write("x".repeat(8193)),
      { message: "secret-tool stores at most 8192 bytes; the value has 8193" });
    assert.deepEqual(logged().split("\n").filter(Boolean).map((line) => line.split(" ")[1]), ["clear"]);
    const locked = script("st-limit-locked", "echo 'locked collection' >&2; exit 1");
    assert.throws(() => new SecretToolStore("plus4u-login-test", locked).write("x".repeat(8193)),
      { message: "secret-tool stores at most 8192 bytes; the value has 8193; "
        + "the older entry could not be deleted (secret-tool clear failed: locked collection)" });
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
