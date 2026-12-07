// Runs runCli() in a child process with the browser sign-in faked.
// Usage: node driver.mjs <mode> <cli args...>
//   plain: the fake sign-in returns a token immediately.
//   noisy: it also starts a launcher through the real openBrowserQuietly(): the launcher
//          prints junk and leaves a child that lingers for 20 s.
//   hang:  the sign-in never finishes (for Ctrl+C).
// The test service name comes from PLUS4U_LOGIN_TEST_SERVICE.
import { eprint, openBrowserQuietly, runCli } from "../plus4u-login.mjs";
import { makeJwt } from "./helpers.mjs";

// Never fall back to the real shared cache entry "plus4u-login".
if (!process.env.PLUS4U_LOGIN_TEST_SERVICE?.startsWith("plus4u-login-test-")) {
  eprint("driver.mjs needs PLUS4U_LOGIN_TEST_SERVICE starting with plus4u-login-test-");
  process.exit(2);
}

const [mode, ...args] = process.argv.slice(2);
const JUNK = "console.log('JUNK OUT'); console.error('JUNK ERR');"
  + " require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], { stdio: 'inherit' });";

async function fakeLogin() {
  eprint("FAKE-LOGIN");
  if (mode === "noisy") await openBrowserQuietly([process.execPath, ["-e", JUNK]]);
  if (mode === "hang") {
    eprint("WAITING");
    setInterval(() => {}, 1000);
    await new Promise(() => {});
  }
  const expiresAt = new Date(Date.now() + 3600 * 1000);
  return { token: makeJwt({ uuidentity: "1-2345-1", exp: Math.floor(expiresAt / 1000) }), expiresAt };
}

await runCli(args, { login: fakeLogin, service: process.env.PLUS4U_LOGIN_TEST_SERVICE });
