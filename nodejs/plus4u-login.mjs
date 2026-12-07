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

export const VERSION = "1.0.0";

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
