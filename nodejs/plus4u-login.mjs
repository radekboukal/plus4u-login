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

export const VERSION = "1.0.2";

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

// --------------------------------------------------------------------------------------
// OS secret stores, shared with plus4u_login.py. Each has name, read() -> string|null,
// write(string), delete(); errors throw. A secret travels to a child process only through
// stdin and back only through stdout, never in argv or the environment.
// --------------------------------------------------------------------------------------

const STORE_TIMEOUT_MS = 120 * 1000; // leaves time to answer a keyring unlock prompt
const SECRET_TOOL_MAX_BYTES = 8192; // secret-tool store keeps only this much of stdin and still reports success

function runChild(file, args, input, what, timeoutMs = STORE_TIMEOUT_MS) {
  const result = spawnSync(file, args, {
    input, encoding: "utf8", timeout: timeoutMs, windowsHide: true, maxBuffer: 16 * 1024 * 1024,
  });
  // A child that exits early leaves spawnSync with both a status and an EPIPE error: the
  // status (and the child's message) matters more then.
  if (result.error && result.status === null) {
    const err = new Error(`${what} failed: ${errorText(result.error)}`);
    err.timedOut = result.error.code === "ETIMEDOUT";
    throw err;
  }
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
  const lines = result.stdout.split(/\r?\n/).filter(Boolean);
  const reads = ops.filter((op) => op.startsWith("R ")).length;
  if (lines.length !== reads || lines.some((line) => line !== "-" && !line.startsWith("+"))) {
    throw new Error("PowerShell credential helper returned unexpected output");
  }
  return lines.map((line) => (line === "-" ? null : Buffer.from(line.slice(1), "base64")));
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

const ERR_SEC_ITEM_NOT_FOUND = -25300;

/** JavaScript for Automation run by /usr/bin/osascript: one keychain operation on the
 *  generic password with service argv[1] and account argv[2], through SecItem* in
 *  Security.framework. argv[0] is "read", "write" or "delete". It prints "status <OSStatus>",
 *  and for a read that found the item, a space and the data as base64. A write takes the
 *  value as bytes on stdin and keeps them an NSData: they are never an argument, an
 *  environment variable or a file, so no length limit applies. The attribute keys are given
 *  by value ("class", "svce", ...), because the kSec* constants reach JXA as opaque
 *  references that SecItem* refuses (errSecParam). */
export const KEYCHAIN_JXA = [
  "ObjC.import('Foundation'); ObjC.import('Security');",
  "function run(argv) {",
  "  var op = argv[0], q = $.NSMutableDictionary.alloc.init, s;",
  "  q.setObjectForKey($('genp'), $('class'));",
  "  q.setObjectForKey($(argv[1]), $('svce'));",
  "  q.setObjectForKey($(argv[2]), $('acct'));",
  "  if (op === 'read') {",
  "    q.setObjectForKey($.NSNumber.numberWithBool(true), $('r_Data'));",
  "    q.setObjectForKey($('m_LimitOne'), $('m_Limit'));",
  "    var out = Ref();",
  "    s = $.SecItemCopyMatching(q, out);",
  "    if (s !== 0) return 'status ' + s;",
  "    return 'status 0 ' + ObjC.castRefToObject(out[0]).base64EncodedStringWithOptions(0).js;",
  "  }",
  "  if (op === 'delete') return 'status ' + $.SecItemDelete(q);",
  "  if (op !== 'write') return 'unknown operation';",
  "  var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;",
  "  var change = $.NSMutableDictionary.alloc.init;",
  "  change.setObjectForKey(data, $('v_Data'));",
  "  s = $.SecItemUpdate(q, change);",
  "  if (s === -25300) {",
  "    var item = $.NSMutableDictionary.dictionaryWithDictionary(q);",
  "    item.setObjectForKey(data, $('v_Data'));",
  "    s = $.SecItemAdd(item, null);",
  // errSecDuplicateItem: another process added it in the meantime.
  "    if (s === -25299) s = $.SecItemUpdate(q, change);",
  "  }",
  "  return 'status ' + s;",
  "}",
].join("\n");

/** Generic password in the user's default keychain, stored as the UTF-8 bytes of the value
 *  as plus4u_login.py stores it. Every operation runs KEYCHAIN_JXA in /usr/bin/osascript,
 *  so the items the Node tool creates trust that one program and it reads them without a
 *  prompt. The value is never in argv. */
export class MacKeychainStore {
  constructor(service, osascript = "/usr/bin/osascript", timeoutMs = STORE_TIMEOUT_MS) {
    if (!SAFE_SERVICE.test(service)) throw new Error(`unsafe keychain service name: ${printable(service)}`);
    this.name = "macOS Keychain";
    this.service = service;
    this.osascript = osascript;
    this.timeoutMs = timeoutMs;
  }

  /** {status, data} of one helper run. The helper's stderr never goes into a message: it
   *  is not supposed to hold the value, but nothing here depends on that. */
  #run(op, input = "") {
    const result = runChild(this.osascript, ["-l", "JavaScript", "-e", KEYCHAIN_JXA, op, this.service, ACCOUNT],
      input, "osascript keychain helper", this.timeoutMs);
    if (result.status !== 0) throw new Error(`osascript keychain helper exited with ${result.status ?? result.signal}`);
    const match = /^status (-?\d+)(?: ([A-Za-z0-9+/]*={0,2}))?\n?$/.exec(result.stdout);
    if (!match) throw new Error("osascript keychain helper returned unexpected output");
    return { status: Number(match[1]), data: match[2] };
  }

  read() {
    const { status, data } = this.#run("read");
    if (status === ERR_SEC_ITEM_NOT_FOUND) return null;
    if (status !== 0 || data === undefined) throw new Error(`Keychain read failed (OSStatus ${status})`);
    return Buffer.from(data, "base64").toString("utf8");
  }

  /** Like plus4u_login.py, a write trusts the status of the keychain call and reads
   *  nothing back: there is no lock on macOS, and a read-back could see the other tool's
   *  newer token and take it for a failed write. A read would also ask again for an item
   *  that the other tool wrote last, unless the user chose "Always Allow". */
  write(value) {
    let status;
    try {
      ({ status } = this.#run("write", value));
    } catch (err) {
      if (err.timedOut) {
        // Most likely an unanswered keychain dialog: a delete would wait just as long.
        err.message += "; the older entry was not deleted";
      } else {
        this.#deleteAfterFailedWrite(err);
      }
      throw err;
    }
    if (status !== 0) {
      const err = new Error(`Keychain write failed (OSStatus ${status})`);
      this.#deleteAfterFailedWrite(err);
      throw err;
    }
  }

  /** An older value must not stay: it may hold the token of another identity. When the
   *  keychain refuses the delete too (locked, or the dialog denied), the message says so;
   *  it never holds the value. */
  #deleteAfterFailedWrite(err) {
    try {
      this.delete();
    } catch (deleteErr) {
      err.message += `; the older entry could not be deleted (${errorText(deleteErr)})`;
    }
  }

  delete() {
    const { status } = this.#run("delete");
    if (status !== 0 && status !== ERR_SEC_ITEM_NOT_FOUND) throw new Error(`Keychain delete failed (OSStatus ${status})`);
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
    const size = Buffer.byteLength(value, "utf8");
    if (size > SECRET_TOOL_MAX_BYTES) {
      // Storing it would keep a cut value. Clear the older entry, which may belong to
      // another identity, so that it is not returned in place of this sign-in.
      const err = new Error(`secret-tool stores at most ${SECRET_TOOL_MAX_BYTES} bytes; the value has ${size}`);
      try {
        this.delete();
      } catch (deleteErr) {
        err.message += `; the older entry could not be deleted (${errorText(deleteErr)})`;
      }
      throw err;
    }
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
    if (!fs.existsSync("/usr/bin/osascript")) {
      eprint("Warning: the OS secret store is not usable (osascript not found).");
      return null;
    }
    return new MacKeychainStore(service);
  }
  const exe = findOnPath("secret-tool");
  return exe ? new SecretToolStore(service, exe) : null;
}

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
 *  json.dumps(..., separators=(",", ":")).
 *  Both tools then store the same bytes. */
export function asciiJson(value) {
  return JSON.stringify(value).replace(/[\u0080-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function writeCache(store, token, expiresAt) {
  const value = { version: 2, token, expiresAt: iso(expiresAt), provider: CONFIG.uri, client: CONFIG.clientId };
  try {
    store.write(asciiJson(value));
  } catch (err) {
    eprint(`Warning: the token was not cached (${store.name}): ${errorText(err)}`);
  }
}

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
        if (size > MAX_RESPONSE_BYTES) {
          reject(new LoginError(`Response from ${host} is too large`));
          req.destroy();
        } else {
          chunks.push(chunk);
        }
      });
      // A response cut off before its end (aborted socket) must settle too; settling is once only.
      res.on("error", (err) => reject(new LoginError(`Cannot reach ${host}: ${printable(err.message || "connection closed")}`)));
      res.on("close", () => {
        if (!res.complete) reject(new LoginError(`Cannot reach ${host}: connection closed`));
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
  const opener = findOnPath("xdg-open", env); // absolute PATH entries only
  return opener ? [opener, [url]] : null;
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
  if (!Number.isFinite(timeoutS) || timeoutS <= 0) throw new LoginError("timeoutS must be a positive number of seconds");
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
  // Python's datetime cannot represent an expiry after the year 9999.
  if (!Number.isFinite(expiry) || expiry > Date.UTC(9999, 11, 31, 23, 59, 59, 999)) throw new LoginError("The token has an invalid expiry");
  if (expiry <= now) throw new LoginError("Received an already expired token");
  requireRemainingLifetime(expiry);
  eprint(`Signed in as ${printable(String(claims.uuidentity))}, token valid until ${iso(expiry)}.`);
  return { token, expiresAt: new Date(expiry) };
}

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
