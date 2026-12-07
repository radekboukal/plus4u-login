import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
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
  assert.deepEqual(browserCommand(url, "win32", {}),
    ["C:\\Windows\\System32\\rundll32.exe", ["url.dll,FileProtocolHandler", url]]);
  assert.deepEqual(browserCommand(url, "darwin", {}), ["/usr/bin/open", [url]]);
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), "p4u-xdg-"));
  try {
    const empty = { DISPLAY: ":0", PATH: bin };
    assert.equal(browserCommand(url, "linux", empty), null); // no xdg-open on PATH
    assert.equal(browserCommand(url, "linux", { DISPLAY: ":0", PATH: "relative/bin" }), null);
    const opener = path.join(bin, "xdg-open");
    fs.writeFileSync(opener, "#!/bin/sh\n", { mode: 0o755 });
    assert.deepEqual(browserCommand(url, "linux", { DISPLAY: ":0", PATH: bin }), [opener, [url]]);
    assert.deepEqual(browserCommand(url, "linux", { WAYLAND_DISPLAY: "wayland-0", PATH: bin }), [opener, [url]]);
    assert.equal(browserCommand(url, "linux", { PATH: bin }), null); // no graphical session
  } finally {
    fs.rmSync(bin, { recursive: true, force: true });
  }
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

test("an expiry beyond the year 9999 is invalid", async (t) => {
  captureStderr(t);
  const year10000 = Date.UTC(10000, 0, 1) / 1000;
  const { httpJson } = provider({ response: { id_token: idToken({ exp: year10000 }) } });
  await assert.rejects(browserLogin({}, { httpJson, browser: signingBrowser() }), /invalid expiry/);
});

test("timeoutS must be a positive finite number", async (t) => {
  captureStderr(t);
  for (const timeoutS of [NaN, Infinity, 0, -5, "10"]) {
    const { calls, httpJson } = provider();
    await assert.rejects(browserLogin({ timeoutS }, { httpJson, browser: signingBrowser() }),
      /timeoutS must be a positive number of seconds/);
    assert.equal(calls.length, 0);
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
