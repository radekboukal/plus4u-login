"""Tests for plus4u_login.py. Standard library only; runs on Windows, macOS and Linux.

    python -I -m unittest discover -s tests -v

The browser sign-in is mocked, so no Plus4U account is needed. The real OS secret store is
used under a unique test service name and cleaned up afterwards.

Environment:
    PLUS4U_TEST_EXPECT_STORE  windows | macos | secret-tool | none
                              fail (instead of skipping) when a different store is found (for CI)
    PLUS4U_TEST_SKIP_NETWORK  set to skip the one test that contacts uuidentity.plus4u.net
"""
import base64
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import plus4u_login as m  # noqa: E402

TEST_SERVICE = f"plus4u-login-test-{os.getpid()}"
m.KEYRING_SERVICE = TEST_SERVICE
STORE = m.open_store()
STORE_KIND = {m.WindowsStore: "windows", m.MacKeychainStore: "macos", m.SecretToolStore: "secret-tool"}.get(
    type(STORE), "none")


def jwt(exp: int, pad: int = 0) -> str:
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return enc({"alg": "none"}) + "." + enc({"uuidentity": "1-2345-1", "exp": exp, "pad": "x" * pad}) + ".sig"


def drive(mode, *args, stdout=subprocess.PIPE):
    env = dict(os.environ, PLUS4U_LOGIN_TEST_SERVICE=TEST_SERVICE)
    return subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "_driver.py"), mode, *args],
                          stdout=stdout, stderr=subprocess.PIPE, env=env, timeout=60)


def windows_entries() -> int:
    out = subprocess.run(["cmdkey", "/list"], capture_output=True, text=True).stdout
    return out.count(TEST_SERVICE)


def tearDownModule():
    if STORE:
        STORE.delete()


needs_store = unittest.skipIf(STORE is None, "no OS secret store on this machine")


class PlatformTests(unittest.TestCase):
    def test_expected_store(self):
        expected = os.environ.get("PLUS4U_TEST_EXPECT_STORE")
        if not expected:
            self.skipTest("PLUS4U_TEST_EXPECT_STORE not set")
        self.assertEqual(STORE_KIND, expected)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
    def test_headless_linux_does_not_open_browser(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(m._has_gui())
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0"}, clear=True):
            self.assertTrue(m._has_gui())

    @unittest.skipIf(sys.platform.startswith("linux"), "Windows and macOS")
    def test_desktop_platforms_open_browser(self):
        self.assertTrue(m._has_gui())


@needs_store
class StoreTests(unittest.TestCase):
    def setUp(self):
        STORE.delete()

    def tearDown(self):
        STORE.delete()

    def test_roundtrip(self):
        STORE.write('{"a":1}')
        self.assertEqual(m._json_dict(STORE.read()), {"a": 1})

    def test_large_value_roundtrip(self):
        big = json.dumps({"token": "b" * 4000})
        STORE.write(big)
        self.assertEqual(m._json_dict(STORE.read()), {"token": "b" * 4000})

    def test_overwrite_and_delete(self):
        STORE.write('{"a":1}')
        STORE.write('{"a":2}')
        self.assertEqual(m._json_dict(STORE.read()), {"a": 2})
        STORE.delete()
        self.assertIsNone(STORE.read())
        STORE.delete()  # deleting a missing entry is fine


@unittest.skipUnless(os.name == "nt", "Windows only")
class WindowsStoreTests(unittest.TestCase):
    def setUp(self):
        STORE.delete()

    def tearDown(self):
        STORE.delete()

    def test_chunks_created_and_cleaned_up(self):
        STORE.write(json.dumps({"token": "b" * 4000}))
        self.assertGreaterEqual(windows_entries(), 4)
        STORE.write('{"a":2}')
        self.assertEqual(windows_entries(), 1)
        STORE.delete()
        self.assertEqual(windows_entries(), 0)

    def test_tampered_chunk_index_is_ignored_quickly(self):
        STORE._write(STORE._target(), json.dumps({"chunks": 10 ** 9}))
        started = time.time()
        STORE.read()
        self.assertLess(time.time() - started, 1)
        self.assertEqual(STORE._chunk_count('{"chunks": true}'), 0)

    def test_corrupt_utf16_entry_reads_as_missing(self):
        buf = m.ctypes.create_string_buffer(b"\x00\xd8", 2)
        cred = m._CREDENTIALW()
        cred.Type, cred.TargetName, cred.UserName, cred.Persist = 1, STORE._target(), "token", 2
        cred.CredentialBlobSize = 2
        cred.CredentialBlob = m.ctypes.cast(buf, m.ctypes.POINTER(m.ctypes.c_ubyte))
        self.assertTrue(m._advapi32.CredWriteW(m.ctypes.byref(cred), 0))
        self.assertIsNone(STORE.read())


@needs_store
class CacheTests(unittest.TestCase):
    def setUp(self):
        STORE.delete()
        self.expiry = datetime.now(timezone.utc) + timedelta(hours=1)

    def tearDown(self):
        STORE.delete()

    def write_raw(self, **overrides):
        value = {"token": jwt(int(self.expiry.timestamp())), "expiresAt": m.iso(self.expiry),
                 "provider": m.OIDC_URI, "client": m.OIDC_CLIENT_ID}
        value.update(overrides)
        STORE.write(json.dumps(value))

    def test_valid_cache_is_used(self):
        m.write_cache(STORE, jwt(int(self.expiry.timestamp())), self.expiry)
        self.assertEqual(m.read_cache(STORE)["uuIdentity"], "1-2345-1")

    def test_other_provider_or_client_is_ignored(self):
        m.write_cache(STORE, jwt(int(self.expiry.timestamp())), self.expiry)
        with mock.patch.object(m, "OIDC_URI", "https://other.example/oidc"):
            self.assertIsNone(m.read_cache(STORE))
        with mock.patch.object(m, "OIDC_CLIENT_ID", "other-client"):
            self.assertIsNone(m.read_cache(STORE))

    def test_token_close_to_expiry_is_ignored(self):
        soon = datetime.now(timezone.utc) + timedelta(minutes=4)
        m.write_cache(STORE, jwt(int(soon.timestamp())), soon)
        self.assertIsNone(m.read_cache(STORE))

    def test_bad_entries_are_ignored(self):
        for overrides in ({"expiresAt": "2099-01-01T00:00:00"},      # no time zone
                          {"expiresAt": "not a date"},
                          {"token": "not-a-jwt"},
                          {"token": 42}):
            with self.subTest(overrides=overrides):
                self.write_raw(**overrides)
                self.assertIsNone(m.read_cache(STORE))
        STORE.write("not json at all")
        self.assertIsNone(m.read_cache(STORE))


class GetTokenTests(unittest.TestCase):
    def setUp(self):
        if STORE:
            STORE.delete()
        self.calls = 0

        def fake_login(open_browser=True, timeout_s=300, minutes=60):
            self.calls += 1
            exp = datetime.now(timezone.utc) + timedelta(minutes=minutes)
            return {"token": jwt(int(exp.timestamp()), pad=self.calls), "expiresAt": exp}
        patcher = mock.patch.object(m, "browser_login", side_effect=fake_login)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        if STORE:
            STORE.delete()

    @needs_store
    def test_cache_hit_force_and_no_cache(self):
        first = m.get_token()
        self.assertEqual((m.get_token(), self.calls), (first, 1))
        self.assertNotEqual(m.get_token(force=True), first)
        self.assertEqual(self.calls, 2)
        m.get_token(use_cache=False)
        self.assertEqual(self.calls, 3)

    def test_signs_in_without_store(self):
        with mock.patch.object(m, "open_store", return_value=None):
            m.get_token()
            m.get_token()
        self.assertEqual(self.calls, 2)


class CliTests(unittest.TestCase):
    def setUp(self):
        if STORE:
            STORE.delete()

    def tearDown(self):
        if STORE:
            STORE.delete()

    def test_token_to_pipe(self):
        p = drive("plain", "token")
        self.assertEqual(p.returncode, 0, p.stderr)
        token = p.stdout.decode()
        self.assertEqual(token.count("."), 2)
        self.assertNotIn("\n", token)
        second = drive("plain", "token")
        self.assertEqual(second.returncode, 0, second.stderr)
        if STORE:
            self.assertEqual(second.stdout.decode(), token)
            self.assertNotIn(b"FAKE-LOGIN", second.stderr)
        else:
            self.assertIn(b"FAKE-LOGIN", second.stderr)

    def test_browser_never_touches_the_callers_pipes(self):
        started = time.time()
        p = drive("noisy", "token", "--force")
        elapsed = time.time() - started
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn(b"JUNK", p.stdout)
        self.assertNotIn(b"JUNK", p.stderr)
        self.assertEqual(p.stdout.count(b"."), 2)
        self.assertLess(elapsed, 5, "a lingering browser kept the pipes open")

    def test_token_refuses_a_file(self):
        with tempfile.TemporaryFile() as f:
            p = drive("plain", "token", stdout=f)
            f.seek(0)
            self.assertEqual(f.read(), b"")
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"must be a pipe", p.stderr)

    def test_timeout_must_be_positive(self):
        p = drive("plain", "token", "--timeout", "0")
        self.assertEqual(p.returncode, 2)

    def test_status_and_logout(self):
        token = drive("plain", "token").stdout
        p = drive("plain", "status")
        info = json.loads(p.stdout)
        self.assertNotIn(token, p.stdout)
        if STORE:
            self.assertEqual((p.returncode, info["authenticated"], info["uuIdentity"]), (0, True, "1-2345-1"))
            self.assertEqual(info["store"], STORE.name)
        else:
            self.assertEqual((p.returncode, info["authenticated"], info["store"]), (1, False, None))
        self.assertEqual(drive("plain", "logout").returncode, 0)
        self.assertFalse(json.loads(drive("plain", "status").stdout)["authenticated"])


class SecretToolMockTests(unittest.TestCase):
    """The Linux store with secret-tool mocked, so it runs everywhere."""

    def run_with(self, responses):
        calls = []
        replies = iter(responses)

        def fake_run(cmd, input=None, stdin=None, **_kw):
            calls.append((cmd, input, stdin))
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            return subprocess.CompletedProcess(cmd, reply[0], stdout=reply[1], stderr=reply[2])
        return calls, mock.patch.object(m.subprocess, "run", side_effect=fake_run)

    def test_secret_only_on_stdin(self):
        calls, patch = self.run_with([(0, "", "")])
        with patch:
            m.SecretToolStore("/usr/bin/secret-tool").write("SECRET-VALUE")
        cmd, stdin_text, _ = calls[0]
        self.assertEqual(stdin_text, "SECRET-VALUE")
        self.assertNotIn("SECRET-VALUE", " ".join(cmd))

    def test_lookup_results(self):
        calls, patch = self.run_with([(1, "", ""), (0, '{"x":1}\n', ""), (1, "", "Cannot autolaunch D-Bus")])
        store = m.SecretToolStore("/usr/bin/secret-tool")
        with patch:
            self.assertIsNone(store.read())
            self.assertEqual(calls[0][2], subprocess.DEVNULL)
            self.assertEqual(m._json_dict(store.read()), {"x": 1})
            with self.assertRaisesRegex(OSError, "D-Bus"):
                store.read()

    def test_failures_become_oserror(self):
        store = m.SecretToolStore("/usr/bin/secret-tool")
        _, patch = self.run_with([subprocess.TimeoutExpired("secret-tool", 120)])
        with patch, self.assertRaises(OSError):
            store.read()
        _, patch = self.run_with([(1, "", ""), (1, "", "No such secret collection")])
        with patch:
            store.delete()  # nothing to clear: fine
            with self.assertRaises(OSError):
                store.delete()


class CallbackTests(unittest.TestCase):
    STATE = "s" * 32

    def setUp(self):
        self.port, self.cb, self.servers = m.start_callback(self.STATE)
        self.addCleanup(m.stop_callback, self.servers)

    def get(self, query, path="/", host="127.0.0.1"):
        try:
            with urllib.request.urlopen(f"http://{host}:{self.port}{path}{query}", timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            e.close()
            return e.code

    def test_start_does_no_reverse_dns_lookup(self):
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("getfqdn called")):
            port, _cb, servers = m.start_callback("x" * 32)
        m.stop_callback(servers)
        self.assertTrue(all(s.server_name == "localhost" and s.server_port == port for s in servers))

    def test_port_cannot_be_taken_over(self):
        targets = [(socket.AF_INET, "127.0.0.1")] + ([(socket.AF_INET6, "::1")] if len(self.servers) == 2 else [])
        for family, host in targets:
            with self.subTest(host=host), socket.socket(family, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with self.assertRaises(OSError):
                    s.bind((host, self.port))

    def test_rejects_bad_requests(self):
        self.assertEqual(self.get("?state=bad&code=c"), 400)
        self.assertEqual(self.get("?state=%C3%A9&code=c"), 400)
        self.assertEqual(self.get(f"?state={self.STATE}&state={self.STATE}&code=c"), 400)
        self.assertEqual(self.get(f"?state={self.STATE}&code=c", path="/x"), 404)
        self.assertEqual(self.get(f"?state={self.STATE}"), 400)
        self.assertFalse(self.cb.done.is_set())

    def test_accepts_one_valid_callback_despite_idle_preconnect(self):
        host = "[::1]" if len(self.servers) == 2 else "127.0.0.1"
        with socket.create_connection(("127.0.0.1", self.port)):
            self.assertEqual(self.get(f"?state={self.STATE}&code=thecode", host=host), 200)
        self.assertEqual(self.cb.code, "thecode")
        self.assertEqual(self.get(f"?state={self.STATE}&code=other"), 404)
        self.assertEqual(self.cb.code, "thecode")

    def test_reports_provider_error(self):
        self.get(f"?state={self.STATE}&error=access_denied&error_description=User%20cancelled%0A")
        self.assertEqual(self.cb.error, "Sign-in failed: access_denied User cancelled")


class HttpTests(unittest.TestCase):
    def test_redirects_are_not_followed(self):
        class Redirect(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://example.com/")
                self.end_headers()
        # _LoopbackServer skips HTTPServer's reverse DNS lookup, which takes ~35 s on macOS runners.
        server = m._LoopbackServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.handle_request, daemon=True).start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                m._OPENER.open(f"http://127.0.0.1:{server.server_address[1]}/", timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            ctx.exception.close()
        finally:
            server.server_close()

    def test_connection_error_becomes_login_error(self):
        with self.assertRaisesRegex(m.LoginError, "Cannot reach"):
            m.http_json("https://127.0.0.1:1/x")

    def test_non_https_endpoint_refused(self):
        with self.assertRaises(m.LoginError):
            m.http_json("http://uuidentity.plus4u.net/")

    def test_error_summary_keeps_only_codes(self):
        body = {"error": "invalid_grant", "uuAppErrorMap": {"uu-oidc/invalidCode": {"code": "SECRET"}}}
        self.assertEqual(m._error_summary(json.dumps(body).encode()), " (invalid_grant, uu-oidc/invalidCode)")
        self.assertEqual(m._error_summary(b"<html>code=SECRET</html>"), "")

    @unittest.skipIf(os.environ.get("PLUS4U_TEST_SKIP_NETWORK"), "PLUS4U_TEST_SKIP_NETWORK is set")
    def test_plus4u_discovery(self):
        meta = m.get_metadata()
        self.assertTrue(meta["token_endpoint"].startswith("https://"))


if __name__ == "__main__":
    unittest.main()
