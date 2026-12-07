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
