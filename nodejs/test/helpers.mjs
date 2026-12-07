import { Buffer } from "node:buffer";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
export const REPO_ROOT = path.dirname(ROOT); // where plus4u_login.py lives
export const MODULE_URL = pathToFileURL(path.join(ROOT, "plus4u-login.mjs")).href;
export const DRIVER = path.join(ROOT, "test", "driver.mjs");

export function b64url(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export function makeJwt(claims, header = { alg: "none" }) {
  return `${b64url(header)}.${b64url(claims)}.sig`;
}

/** A store service name of its own per test file; never the real "plus4u-login". */
export function testService() {
  return `plus4u-login-test-node-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
}

/** Runs node with the given arguments. */
export function runNode(nodeArgs, opts) {
  return run(process.execPath, nodeArgs, opts);
}

/** Runs a program. Resolves when the process has exited AND every pipe it held is
 *  closed, so a grandchild holding a pipe shows up as a timeout. */
export function run(file, args, { stdio = ["ignore", "pipe", "pipe"], env = {}, timeoutMs = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { stdio, env: { ...process.env, ...env } });
    const out = [];
    const err = [];
    child.stdout?.on("data", (chunk) => out.push(chunk));
    child.stderr?.on("data", (chunk) => err.push(chunk));
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`timed out: ${path.basename(file)} ${args.join(" ")}`));
    }, timeoutMs);
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8") });
    });
  });
}

export function httpGet(host, port, pathAndQuery) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, path: pathAndQuery, method: "GET", agent: false }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

export function memoryStore(value = null) {
  return {
    name: "memory",
    value,
    read() { return this.value; },
    write(next) { this.value = next; },
    delete() { this.value = null; },
  };
}
