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
    // Larger than a Windows credential and than a command line of "security -i".
    const value = "x".repeat(20000);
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

  // A fake osascript that keeps its stdin and answers with the given SecItemUpdate
  // statuses in turn; a fake security whose find-generic-password prints `find`.
  const fakeKeychain = (name, statuses, find = `cat '${log}.osascript-in'; printf '\\n'`) => {
    for (const file of [log, `${log}.osascript-in`, `${log}.osascript-count`]) fs.rmSync(file, { force: true });
    const osascript = script(`${name}-osascript`, [
      `cat > '${log}.osascript-in'`,
      `n=$(cat '${log}.osascript-count' 2>/dev/null || echo 0); echo $((n + 1)) > '${log}.osascript-count'`,
      `set -- ${statuses.join(" ")}; shift $n; printf 'status %s\\n' "$1"`,
    ].join("\n"));
    const security = script(`${name}-security`, `case "$1" in find-generic-password) ${find};; esac; exit 0`);
    return new MacKeychainStore("plus4u-login-test", security, osascript);
  };
  const logged = () => fs.readFileSync(log, "utf8");
  const calls = () => logged().split("\n").filter((line) => line.startsWith("ARGS"));

  test("a long keychain value travels whole on the stdin of osascript, never in argv", () => {
    const value = `{"token":"${"t".repeat(100000)}"}`;
    fakeKeychain("long", [0]).write(value);
    assert.equal(fs.readFileSync(`${log}.osascript-in`, "utf8"), value);
    assert.match(logged(), /^ARGS -l JavaScript -e ObjC\.import/);
    assert.match(logged(), /SecItemUpdate[\s\S]* plus4u-login-test token\n/);
    assert.doesNotMatch(logged(), /tttt/);
  });

  test("a missing keychain item is created empty by security, then updated", () => {
    fakeKeychain("missing", [-25300, 0]).write("value");
    assert.equal(calls().filter((line) => line.startsWith("ARGS -l JavaScript")).length, 2);
    assert.ok(calls().includes("ARGS add-generic-password -s plus4u-login-test -a token -w "), logged());
    assert.doesNotMatch(logged(), /value/);
  });

  test("a failed keychain write deletes the older entry", () => {
    const store = fakeKeychain("failing", [-25293]);
    assert.throws(() => store.write("value"), /SecItemUpdate failed \(OSStatus -25293\)/);
    assert.ok(calls().includes("ARGS delete-generic-password -s plus4u-login-test -a token"), logged());
  });

  test("a keychain write that does not stick fails and deletes the entry", () => {
    const store = fakeKeychain("ignored", [0], "printf 'older\\n'");
    assert.throws(() => store.write("value"), /Keychain write failed/);
    assert.ok(calls().includes("ARGS delete-generic-password -s plus4u-login-test -a token"), logged());
  });

  test("osascript output never reaches the error message", () => {
    const value = "SECRET-TOKEN-VALUE";
    const security = script("security-quiet", "exit 0");
    for (const body of ["cat >&2; exit 1", "cat; exit 0", "cat > /dev/null; kill -9 $$"]) {
      const osascript = script(`osascript-${body.length}`, body);
      let message = "";
      try {
        new MacKeychainStore("plus4u-login-test", security, osascript).write(value);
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
