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
  assert.equal(VERSION, "1.0.2");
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
