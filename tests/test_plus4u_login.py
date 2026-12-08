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
import errno
import hashlib
import http.server
import io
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
import urllib.parse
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


def jwt(exp: int, pad: int = 0, identity: str = "1-2345-1", **claims) -> str:
    """A token shaped like a Plus4U id_token. A claim passed as None is left out."""
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    payload = {"uuidentity": identity, "exp": exp, "pad": "x" * pad, "iss": m.OIDC_URI,
               "aud": [m.OIDC_CLIENT_ID, "https://", "http://localhost"]}
    payload.update(claims)
    return enc({"alg": "none"}) + "." + enc({k: v for k, v in payload.items() if v is not None}) + ".sig"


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

    def test_browser_opens_in_a_process_without_standard_streams(self):
        # pythonw.exe, a Windows service or a GUI application: sys.stdout and sys.stderr are None
        # and descriptors 1 and 2 do not exist.
        code = (
            "import os, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import plus4u_login as m\n"
            "m._BROWSER_SCRIPT = 'import pathlib, sys; pathlib.Path(sys.argv[1]).touch()'\n"
            "sys.stdout = sys.stderr = None\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "m._open_browser_quietly(sys.argv[2])\n")
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "opened")
            p = subprocess.run([sys.executable, "-I", "-B", "-c", code, ROOT, marker],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(p.returncode, 0)
            self.assertTrue(os.path.isfile(marker))

    def test_stdout_holds_only_the_token_when_a_standard_stream_is_missing(self):
        # e.g. `python plus4u_login.py token 2>&-` or `<&-`: Python sets the stream to None and
        # the descriptor is free, so the next os.dup() or os.open() lands on it.
        code = (
            "import os, sys\n"
            "from datetime import datetime, timedelta, timezone\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import plus4u_login as m\n"
            "missing = int(sys.argv[2])\n"
            "os.close(missing)\n"
            "if missing == 0:\n"
            "    sys.stdin = None\n"
            "else:\n"
            "    sys.stderr = None\n"
            "m._BROWSER_SCRIPT = \"import os; os.write(1, b'JUNK'); os.write(2, b'JUNK')\"\n"
            "def fake_login(open_browser=True, timeout_s=300):\n"
            "    m.eprint('MESSAGE')\n"
            "    m._open_browser_quietly('https://example.invalid/')\n"
            "    m.eprint('MESSAGE')\n"
            "    expiry = datetime.now(timezone.utc) + timedelta(hours=1)\n"
            "    return {'token': 'HEADER.PAYLOAD.SIG', 'expiresAt': expiry}\n"
            "m.browser_login = fake_login\n"
            "os._exit(m.main(['token', '--no-cache']))\n")
        for missing in (0, 2):
            with self.subTest(missing_descriptor=missing):
                p = subprocess.run([sys.executable, "-I", "-B", "-c", code, ROOT, str(missing)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
                self.assertEqual((p.returncode, p.stdout), (0, b"HEADER.PAYLOAD.SIG"))

    def test_overlapping_browser_launches_preserve_host_output(self):
        # Inspect the real output descriptors while both launcher calls are in progress.
        arrived = threading.Barrier(3)
        finish = threading.Event()

        def wait_for_host(*args, **kwargs):
            arrived.wait(timeout=5)
            finish.wait(timeout=5)

        original = [os.fstat(fd) for fd in (1, 2)]
        with mock.patch.object(subprocess, "run", side_effect=wait_for_host):
            threads = [threading.Thread(target=m._open_browser_quietly, args=("unused",))
                       for _ in range(2)]
            for thread in threads:
                thread.start()
            try:
                arrived.wait(timeout=5)
                for fd, before in zip((1, 2), original):
                    self.assertEqual(os.fstat(fd).st_mode, before.st_mode)
                    self.assertTrue(os.path.samestat(before, os.fstat(fd)))
            finally:
                finish.set()
                for thread in threads:
                    thread.join()

    def test_messages_are_dropped_without_stderr(self):
        # print(file=None) would write to stdout, which may be the token pipe.
        out = io.StringIO()
        with mock.patch.object(sys, "stderr", None), mock.patch.object(sys, "stdout", out):
            m.eprint("MESSAGE")
        self.assertEqual(out.getvalue(), "")

    def test_messages_to_a_closed_stderr_do_not_stop_the_sign_in(self):
        closed = io.StringIO()
        closed.close()
        with mock.patch.object(sys, "stderr", closed):
            m.eprint("MESSAGE")  # the reader of stderr went away: no ValueError, no OSError


class TokenHelperTests(unittest.TestCase):
    def test_deeply_nested_json_counts_as_no_value(self):
        self.assertIsNone(m._json_dict("[" * 200000))

    def test_malformed_jwt_is_rejected(self):
        payload = base64.urlsafe_b64encode(b"[1]").decode()
        for token in ("only.two", "a.!.c", f"a.{payload}.c", "a.éééé.c"):
            with self.subTest(token=token), self.assertRaises(m.LoginError):
                m.jwt_claims(token)

    def test_token_must_consist_of_three_base64url_parts(self):
        payload = base64.urlsafe_b64encode(b'{"exp": 1}').rstrip(b"=").decode()
        self.assertEqual(m.jwt_claims(f"h.{payload}.s"), {"exp": 1})
        self.assertEqual(m.jwt_claims(f"h.{payload}."), {"exp": 1})  # an unsigned token has an empty signature
        for token in (f"h\nINJECTED.{payload}.s", f"h.{payload}.s\n", f"h.{payload}.s x", f" h.{payload}.s",
                      f"h.{payload}=.s", f"h.{payload}.\x1b[31m", f".{payload}.s"):
            with self.subTest(token=token), self.assertRaises(m.LoginError):
                m.jwt_claims(token)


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

    def test_chunk_writer_waits_for_another_process(self):
        code = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import plus4u_login as m\n"
            "m.KEYRING_SERVICE = sys.argv[2]\n"
            "print('ready', flush=True)\n"
            "sys.stdin.buffer.read(1)\n"
            "m.WindowsStore().write('b' * 4000)\n")
        STORE.write("a" * 4000)
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", code, ROOT, TEST_SERVICE],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            with STORE._lock():
                self.assertEqual(child.stdout.readline().strip(), b"ready")
                child.stdin.write(b"x")
                child.stdin.flush()
                with self.assertRaises(subprocess.TimeoutExpired):
                    child.wait(timeout=0.25)
                self.assertEqual(STORE._read(STORE._target(1)), "a" * STORE.CHUNK_UNITS)
            child.stdin.close()
            self.assertEqual(child.wait(timeout=15), 0)
        self.assertEqual(STORE.read(), "b" * 4000)

    def test_chunks_created_and_cleaned_up(self):
        STORE.write(json.dumps({"token": "b" * 4000}))
        self.assertGreaterEqual(windows_entries(), 4)
        STORE.write('{"a":2}')
        self.assertEqual(windows_entries(), 1)
        STORE.delete()
        self.assertEqual(windows_entries(), 0)

    def test_delete_removes_chunks_when_the_index_is_lost(self):
        STORE.write(json.dumps({"token": "b" * 4000}))
        STORE._write(STORE._target(), "garbage")
        STORE.delete()
        self.assertEqual(windows_entries(), 0)

    def test_overwrite_removes_chunks_when_the_index_is_lost(self):
        STORE.write(json.dumps({"token": "b" * 4000}))
        STORE._write(STORE._target(), "garbage")
        STORE.write('{"a":2}')
        self.assertEqual(windows_entries(), 1)

    def test_large_value_outside_the_basic_plane_roundtrips(self):
        value = "\U0001F600" * 2000  # two UTF-16 units per character
        STORE.write(value)
        self.assertEqual(STORE.read(), value)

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

    def test_parts_of_two_different_values_read_as_missing(self):
        # Another process replacing a token of the same length: the reader sees the index of one
        # value and a part of the other. Without a check the mix would pass as a cached token.
        STORE.write("a" * 4000)
        STORE._write(STORE._target(2), "b" * len(STORE._read(STORE._target(2))))
        self.assertIsNone(STORE.read())

    def test_chunk_index_without_a_digest_reads_as_missing(self):
        STORE.write("a" * 4000)
        STORE._write(STORE._target(), json.dumps({"chunks": STORE._chunk_count(STORE._read(STORE._target()))}))
        self.assertIsNone(STORE.read())


@needs_store
class CacheTests(unittest.TestCase):
    def setUp(self):
        STORE.delete()
        self.expiry = datetime.now(timezone.utc) + timedelta(hours=1)

    def tearDown(self):
        STORE.delete()

    def write_raw(self, **overrides):
        value = {"version": 2, "token": jwt(int(self.expiry.timestamp())), "expiresAt": m.iso(self.expiry),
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
        for overrides in ({"version": None}, {"expiresAt": "2099-01-01T00:00:00"},      # no time zone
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
        with mock.patch.object(m, "open_store", return_value=None), mock.patch.object(m, "eprint"):
            m.get_token()
            m.get_token()
        self.assertEqual(self.calls, 2)

    def test_token_is_returned_when_the_store_refuses_to_read_and_write(self):
        class LockedStore:
            name = "Locked store"

            def read(self):
                raise OSError(errno.EACCES, "locked")

            def write(self, _value):
                raise OSError(errno.EACCES, "locked")
        with mock.patch.object(m, "open_store", return_value=LockedStore()), mock.patch.object(m, "eprint") as eprint:
            token = m.get_token()
        self.assertEqual((token.count("."), self.calls), (2, 1))
        text = " ".join(str(a) for call in eprint.call_args_list for a in call.args)
        self.assertIn("cannot read the token cache (Locked store)", text)
        self.assertIn("the token was not cached (Locked store)", text)

    def test_secret_tool_is_suggested_only_where_it_is_the_store(self):
        for uses_secret_tool in (True, False):
            with self.subTest(uses_secret_tool=uses_secret_tool), \
                    mock.patch.object(m, "open_store", return_value=None), \
                    mock.patch.object(m, "_uses_secret_tool", return_value=uses_secret_tool), \
                    mock.patch.object(m, "eprint") as eprint:
                m.get_token()
                text = " ".join(str(a) for call in eprint.call_args_list for a in call.args)
                self.assertIn("no OS secret store found", text)
                self.assertEqual("secret-tool" in text, uses_secret_tool)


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
        self.assertLess(elapsed, 15, "a lingering browser kept the pipes open")

    def test_token_refuses_a_file(self):
        with tempfile.TemporaryFile() as f:
            p = drive("plain", "token", stdout=f)
            f.seek(0)
            self.assertEqual(f.read(), b"")
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"must be a pipe", p.stderr)

    def test_token_refuses_a_process_without_stdout(self):
        # `>&-`, pythonw.exe: sys.stdout is None.
        with mock.patch.object(sys, "stdout", None), mock.patch.object(m, "eprint") as eprint, \
                mock.patch.object(m, "get_token", side_effect=AssertionError("signed in")):
            self.assertEqual(m.main(["token"]), 2)
        self.assertIn("must be a pipe", eprint.call_args.args[0])

    def test_version_option_prints_the_version(self):
        self.assertRegex(m.__version__, r"^\d+\.\d+\.\d+$")
        p = drive("plain", "--version")
        self.assertEqual((p.returncode, p.stdout.decode().strip()), (0, f"plus4u-login {m.__version__}"))

    def test_timeout_must_be_positive(self):
        p = drive("plain", "token", "--timeout", "0")
        self.assertEqual(p.returncode, 2)

    def test_logout_reports_unavailable_store(self):
        with mock.patch.object(m, "open_store", return_value=None), mock.patch.object(m, "eprint") as log:
            self.assertEqual(m.main(["logout"]), 1)
        self.assertIn("Cannot confirm token removal", log.call_args.args[0])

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
        self.assertEqual(drive("plain", "logout").returncode, 0 if STORE else 1)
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

    def test_value_secret_tool_would_cut_is_refused_and_older_entry_cleared(self):
        # secret-tool store reads at most 8192 bytes of stdin and stores them as if that were all.
        calls, patch = self.run_with([(0, "", "")])
        with patch:
            m.SecretToolStore("/usr/bin/secret-tool").write("é" * 4096)  # exactly 8192 bytes
        self.assertEqual(calls[0][0][1], "store")
        calls, patch = self.run_with([(0, "", "")])
        with patch, self.assertRaisesRegex(OSError, r"at most 8192 bytes; the value has 8193$"):
            m.SecretToolStore("/usr/bin/secret-tool").write("x" * 8193)
        self.assertEqual([cmd[1] for cmd, _, _ in calls], ["clear"])
        calls, patch = self.run_with([(1, "", "locked collection")])
        with patch, self.assertRaisesRegex(
                OSError, r"the value has 8193; the older entry could not be deleted \(.*locked collection\)$"):
            m.SecretToolStore("/usr/bin/secret-tool").write("x" * 8193)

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

    def test_reply_does_not_name_the_python_version(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"GET /?state=bad HTTP/1.1\r\nHost: localhost\r\n\r\n")
            head = s.recv(4096).split(b"\r\n\r\n")[0]
        self.assertIn(b"400", head.split(b"\r\n")[0])
        self.assertNotIn(b"Python", head)
        self.assertNotIn(b"BaseHTTP", head)

    def test_result_survives_a_browser_that_hangs_up_before_the_reply(self):
        with mock.patch.object(m._CallbackHandler, "_reply", side_effect=ConnectionResetError("gone")), \
                mock.patch.object(m._LoopbackServer, "handle_error"):  # keeps the traceback off stderr
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
                s.sendall(f"GET /?state={self.STATE}&code=thecode HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                s.recv(1)  # returns once the server has dropped the connection
            self.assertTrue(self.cb.done.wait(5), "the sign-in would wait until its timeout")
        self.assertEqual(self.cb.code, "thecode")

    def test_another_port_is_used_when_the_ipv6_side_is_taken(self):
        real, attempts = m._LoopbackServer6, []

        def taken_once(address, handler):
            attempts.append(address[1])
            if len(attempts) == 1:
                raise OSError(errno.EADDRINUSE, "address in use")
            return real(address, handler)
        with mock.patch.object(m, "_LoopbackServer6", side_effect=taken_once):
            port, _cb, servers = m.start_callback("x" * 32)
        self.addCleanup(m.stop_callback, servers)
        self.assertEqual((len(attempts), port), (2, attempts[1]))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", attempts[0]))  # the first port was released

    def test_ipv4_alone_without_an_ipv6_loopback(self):
        with mock.patch.object(m, "_LoopbackServer6", side_effect=OSError(errno.EAFNOSUPPORT, "no IPv6")):
            _port, _cb, servers = m.start_callback("x" * 32)
        self.addCleanup(m.stop_callback, servers)
        self.assertEqual(len(servers), 1)


class BrowserLoginTests(unittest.TestCase):
    """The whole sign-in with the provider and the browser faked. The callback is a real HTTP
    request to the real loopback server."""

    def setUp(self):
        self.meta = {"issuer": m.OIDC_URI,
                     "authorization_endpoint": "https://idp.example/auth",
                     "token_endpoint": "https://idp.example/token",
                     "code_challenge_methods_supported": ["plain", "S256"]}
        self.exp = int(time.time()) + 3600
        self.token_response = {"id_token": jwt(self.exp), "expires_in": 7200}
        self.callback = {"code": "the-code"}  # what the browser brings back; None: the user never finishes
        self.auth_endpoint = self.auth = self.token_request = None
        self.messages = []
        # _has_gui: on a headless Linux machine the tool would not open the (fake) browser at all.
        for name, fake in (("http_json", self.fake_http), ("_open_browser_quietly", self.fake_browser),
                           ("_has_gui", lambda: True),
                           ("eprint", lambda *args: self.messages.append(" ".join(map(str, args))))):
            patcher = mock.patch.object(m, name, side_effect=fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_http(self, url, body=None):
        if body is None:
            return self.meta
        self.token_request = (url, body)
        return self.token_response

    def fake_browser(self, url):
        parts = urllib.parse.urlsplit(url)
        self.auth_endpoint = f"{parts.scheme}://{parts.netloc}{parts.path}"
        self.auth = dict(urllib.parse.parse_qsl(parts.query))
        if self.callback is None:
            return
        port = urllib.parse.urlsplit(self.auth["redirect_uri"]).port
        query = urllib.parse.urlencode(dict(self.callback, state=self.auth["state"]))
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/?{query}", timeout=5).close()
        except urllib.error.HTTPError as e:
            e.close()

    def test_authorization_request(self):
        m.browser_login()
        self.assertEqual(self.auth_endpoint, "https://idp.example/auth")
        self.assertEqual((self.auth["client_id"], self.auth["response_type"], self.auth["scope"]),
                         (m.OIDC_CLIENT_ID, "code", m.OIDC_SCOPE))
        self.assertRegex(self.auth["redirect_uri"], r"^http://localhost:\d+$")
        self.assertRegex(self.auth["state"], r"^[0-9a-f]{32}$")

    def test_authorization_endpoint_may_already_have_a_query(self):
        self.meta["authorization_endpoint"] = "https://idp.example/auth?tenant=t1"
        m.browser_login()
        self.assertEqual(self.auth_endpoint, "https://idp.example/auth")
        self.assertEqual((self.auth["tenant"], self.auth["client_id"], self.auth["response_type"]),
                         ("t1", m.OIDC_CLIENT_ID, "code"))

    def test_code_is_exchanged_for_the_token(self):
        result = m.browser_login()
        url, body = self.token_request
        self.assertEqual(url, "https://idp.example/token")
        self.assertEqual((body["grant_type"], body["code"], body["redirect_uri"], body["client_id"]),
                         ("authorization_code", "the-code", self.auth["redirect_uri"], m.OIDC_CLIENT_ID))
        self.assertEqual(result["token"], self.token_response["id_token"])

    def test_pkce_s256_is_used_when_the_provider_supports_it(self):
        m.browser_login()
        verifier = self.token_request[1]["code_verifier"]
        self.assertRegex(verifier, r"^[A-Za-z0-9._~-]{43,128}$")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual((self.auth["code_challenge_method"], self.auth["code_challenge"]), ("S256", challenge))

    def test_each_sign_in_uses_a_fresh_verifier(self):
        m.browser_login()
        first = self.token_request[1]["code_verifier"]
        m.browser_login()
        self.assertNotEqual(self.token_request[1]["code_verifier"], first)

    def test_missing_pkce_support_stops_before_browser_and_exchange(self):
        for methods in (None, [], ["plain"], "S256"):
            with self.subTest(methods=methods):
                self.meta["code_challenge_methods_supported"] = methods
                with self.assertRaisesRegex(m.LoginError, "PKCE S256"):
                    m.browser_login()
                self.assertIsNone(self.auth)
                self.assertIsNone(self.token_request)

    def test_expiry_is_the_earlier_of_exp_and_expires_in(self):
        self.assertEqual(m.browser_login()["expiresAt"], datetime.fromtimestamp(self.exp, timezone.utc))
        self.token_response["expires_in"] = 600
        seconds = (m.browser_login()["expiresAt"] - datetime.now(timezone.utc)).total_seconds()
        self.assertTrue(590 < seconds <= 600, seconds)

    def test_short_lived_token_is_never_cached_or_returned(self):
        for response in ({"id_token": jwt(int(time.time()) + 60)},
                         {"id_token": jwt(self.exp), "expires_in": 60}):
            with self.subTest(response=response), mock.patch.object(m, "open_store") as store:
                self.token_response = response
                with self.assertRaisesRegex(m.LoginError, "five minutes"):
                    m.get_token(force=True)
                store.return_value.write.assert_not_called()

    def test_id_token_requires_numeric_exp_even_with_expires_in(self):
        for exp in (None, "3600", True):
            with self.subTest(exp=exp):
                self.token_response = {"id_token": jwt(exp), "expires_in": 3600}
                with self.assertRaisesRegex(m.LoginError, "numeric exp"):
                    m.browser_login()

    def test_access_token_can_use_expires_in_without_exp(self):
        self.token_response = {"access_token": jwt(None), "expires_in": 3600}
        self.assertEqual(m.browser_login()["token"], self.token_response["access_token"])

    def test_messages_name_the_identity_but_never_hold_the_token(self):
        token = m.browser_login()["token"]
        self.assertTrue(any("1-2345-1" in line for line in self.messages))
        self.assertFalse(any(token in line for line in self.messages))

    def test_id_token_of_another_issuer_is_rejected(self):
        for iss in ("https://other.example/oidc", None, 42):
            with self.subTest(iss=iss):
                self.token_response = {"id_token": jwt(self.exp, iss=iss)}
                with self.assertRaisesRegex(m.LoginError, "another issuer"):
                    m.browser_login()

    def test_id_token_for_another_client_is_rejected(self):
        for aud in ("other-client", ["other-client", "https://"], None, 42):
            with self.subTest(aud=aud):
                self.token_response = {"id_token": jwt(self.exp, aud=aud)}
                with self.assertRaisesRegex(m.LoginError, "another client"):
                    m.browser_login()

    def test_id_token_issuer_and_audience_forms_are_accepted(self):
        for claims in ({"aud": m.OIDC_CLIENT_ID}, {"iss": m.OIDC_URI + "/"}):
            with self.subTest(claims=claims):
                self.token_response = {"id_token": jwt(self.exp, **claims)}
                m.browser_login()

    def test_access_token_fallback_is_not_checked_for_issuer_and_audience(self):
        # Only an id_token is required by OpenID Connect to carry iss and aud.
        self.token_response = {"access_token": jwt(self.exp, iss=None, aud=None)}
        m.browser_login()

    def test_identity_is_printed_without_control_characters(self):
        self.token_response = {"id_token": jwt(self.exp, identity="1-2345-1\x1b[31m\nError: fake")}
        m.browser_login()
        line = next(line for line in self.messages if "Signed in as" in line)
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\n", line)

    def test_metadata_of_another_issuer_is_refused_before_the_browser_opens(self):
        for issuer in ("https://other.example/oidc", None, 42):
            with self.subTest(issuer=issuer):
                self.meta["issuer"] = issuer
                with self.assertRaisesRegex(m.LoginError, "issuer"):
                    m.browser_login()
                self.assertIsNone(self.auth)

    def test_issuer_may_end_with_a_slash(self):
        self.meta["issuer"] = m.OIDC_URI + "/"
        m.browser_login()

    def test_provider_error_stops_the_sign_in(self):
        self.callback = {"error": "access_denied"}
        with self.assertRaisesRegex(m.LoginError, "Sign-in failed: access_denied"):
            m.browser_login()
        self.assertIsNone(self.token_request)

    def test_unfinished_sign_in_times_out(self):
        self.callback = None
        with self.assertRaisesRegex(m.LoginError, "timed out"):
            m.browser_login(timeout_s=0.2)
        port = urllib.parse.urlsplit(self.auth["redirect_uri"]).port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))  # the callback server is gone: its port is free again

    def test_sign_in_is_awaited_in_short_steps(self):
        # One long wait on a lock cannot be interrupted by Ctrl+C on Windows with older Pythons.
        self.callback = None
        waits, real_wait = [], threading.Event.wait

        def spy(event, timeout=None):
            waits.append(timeout)
            return real_wait(event, timeout)
        with mock.patch.object(threading.Event, "wait", spy), self.assertRaisesRegex(m.LoginError, "timed out"):
            m.browser_login(timeout_s=1)
        steps = [w for w in waits if w is not None]
        self.assertTrue(steps and max(steps) <= 0.25, steps)

    def test_very_long_timeout_is_accepted(self):
        m.browser_login(timeout_s=10 ** 20)

    def test_unusable_token_responses_are_rejected(self):
        for response, message in (({}, "no token"),
                                  ({"id_token": "opaque-token"}, "not a valid JWT"),
                                  ({"id_token": jwt(int(time.time()) - 10)}, "expired"),
                                  ({"id_token": jwt(self.exp), "expires_in": float("inf")}, "invalid expiry")):
            with self.subTest(message=message):
                self.token_response = response
                with self.assertRaisesRegex(m.LoginError, message):
                    m.browser_login()

    def test_metadata_without_https_endpoints_is_refused_before_the_browser_opens(self):
        self.meta["token_endpoint"] = "http://idp.example/token"
        with self.assertRaisesRegex(m.LoginError, "HTTPS token_endpoint"):
            m.browser_login()
        self.assertIsNone(self.auth)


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

    def test_http_error_becomes_login_error_with_codes_only(self):
        body = json.dumps({"error": "invalid_grant", "error_description": "code=SECRET"}).encode()
        error = urllib.error.HTTPError("https://idp.example/token", 400, "Bad Request", {}, io.BytesIO(body))
        with mock.patch.object(m._OPENER, "open", side_effect=error):
            with self.assertRaises(m.LoginError) as ctx:
                m.http_json("https://idp.example/token", {"code": "SECRET"})
        self.assertEqual(str(ctx.exception), "HTTP 400 from idp.example (invalid_grant)")

    def test_response_that_is_not_a_json_object_becomes_login_error(self):
        for body in (b"[1, 2]", b"<html>", b"\xff\xfe"):
            with self.subTest(body=body), mock.patch.object(m._OPENER, "open", return_value=io.BytesIO(body)):
                with self.assertRaisesRegex(m.LoginError, "Unexpected response from idp.example"):
                    m.http_json("https://idp.example/token")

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
        self.assertIn("S256", meta.get("code_challenge_methods_supported", []))


if __name__ == "__main__":
    unittest.main()
