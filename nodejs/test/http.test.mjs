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
        else if (req.url === "/cut") {
          res.writeHead(200, { "Content-Type": "application/json", "Content-Length": 1000 });
          res.write("{\"a\"");
          setTimeout(() => req.socket.destroy(), 20);
        }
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

  test("a response cut off before its end is a connection error", { timeout: 5000 }, async () => {
    await assert.rejects(httpJson(`${base}/cut`, null, opts()), (err) => err instanceof LoginError && /^Cannot reach 127\.0\.0\.1:\d+: /.test(err.message));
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
