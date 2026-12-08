#!/usr/bin/env python3
"""
plus4u_login.py - standalone interactive Plus4U login that hands a token to your application.

Python standard library only. Works on Windows, macOS and Linux.

Use it in one of two ways:

    # any language: run it and read the token from stdout (messages go to stderr)
    python plus4u_login.py token

    # Python: import it and keep the token in memory
    from plus4u_login import get_token
    token = get_token()

A valid token is cached in the operating system's own secret store (Windows Credential
Manager, macOS Keychain, Linux Secret Service via secret-tool), so the browser opens only
when there is no token valid for at least 5 more minutes. Without such a store, or with
--no-cache, every call signs in again.

The token is written only to a pipe (never to a terminal or a file) and never logged.

Commands:
    token  [--force] [--no-cache] [--no-browser] [--timeout SECONDS]
    status
    logout
    --version
"""
from __future__ import annotations

__version__ = "1.2.0"

import argparse
import base64
import errno
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

# --------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------

# Public OIDC client of the uuApp devkit, as shipped in the public npm package
# uu_appg01_devkit-common (src/scripts/oidc-client.js, v6.10.3). Override through the environment.
OIDC_CLIENT_ID = os.environ.get("PLUS4U_OIDC_CLIENT_ID", "F64b643R05xQ62696875W1j2")
OIDC_CLIENT_SECRET = os.environ.get(
    "PLUS4U_OIDC_CLIENT_SECRET",
    "2u1q5KU2Z0Bs5SErmYVwM053+zyKDxT7QLU2Q7Rr7nn5t5%Bt80px8mf3$s16FdK",
)
OIDC_URI = os.environ.get(
    "PLUS4U_OIDC_URI", "https://uuidentity.plus4u.net/uu-oidc-maing02/bb977a99f4cc4c37a2afce3fd599d0a7/oidc"
).rstrip("/")
OIDC_SCOPE = "openid https:// http://localhost"  # the devkit default scope

KEYRING_SERVICE = "plus4u-login"
KEYRING_ACCOUNT = "token"
TOKEN_BUFFER_S = 5 * 60          # a cached token must stay valid at least this long
DEFAULT_TOKEN_EXPIRY_S = 60 * 60
HTTP_TIMEOUT_S = 30
SECRET_TOOL_TIMEOUT_S = 120      # leaves time to answer a keyring unlock prompt
SECRET_TOOL_MAX_BYTES = 8192     # secret-tool store keeps only this much of stdin and still reports success


class LoginError(Exception):
    pass


def eprint(*args: object) -> None:
    """Messages go to stderr or nowhere. print(file=None) would write them to stdout, which
    may be the token pipe; and a stderr whose reader went away must not stop the sign-in."""
    if sys.stderr is None:
        return
    try:
        print(*args, file=sys.stderr)
    except (OSError, ValueError):
        pass


def printable(text: str, limit: int = 300) -> str:
    return "".join(c for c in text if c.isprintable())[:limit]


# --------------------------------------------------------------------------------------
# OS secret stores. Each has read() -> str | None, write(str), delete(); errors raise OSError.
# --------------------------------------------------------------------------------------

if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class _CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR),
        ]

    _PCRED = ctypes.POINTER(_CREDENTIALW)
    _advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_PCRED)]
    _advapi32.CredReadW.restype = wintypes.BOOL
    _advapi32.CredWriteW.argtypes = [_PCRED, wintypes.DWORD]
    _advapi32.CredWriteW.restype = wintypes.BOOL
    _advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _advapi32.CredDeleteW.restype = wintypes.BOOL
    _advapi32.CredFree.argtypes = [ctypes.c_void_p]
    _advapi32.CredFree.restype = None


class WindowsStore:
    """Generic credentials in Windows Credential Manager (DPAPI-encrypted per user).

    A credential holds at most 2560 bytes of UTF-16, so a longer value is split into
    "<service>/<account>/1..N" and the main entry holds {"chunks": N, "sha256": "<of the value>"}.
    A per-user lock serializes cache operations. The digest detects incomplete writes."""

    name = "Windows Credential Manager"
    LIMIT_BYTES = 2560
    CHUNK_UNITS = 1200               # UTF-16 code units per chunk (2400 bytes)
    MAX_CHUNKS = 64                  # bounds reading a tampered index
    TYPE_GENERIC, PERSIST_LOCAL_MACHINE, ERROR_NOT_FOUND = 1, 2, 1168

    @staticmethod
    def _target(part: int | None = None) -> str:
        base = f"{KEYRING_SERVICE}/{KEYRING_ACCOUNT}"
        return f"{base}/{part}" if part else base

    def _read(self, target: str) -> str | None:
        pcred = _PCRED()
        if not _advapi32.CredReadW(target, self.TYPE_GENERIC, 0, ctypes.byref(pcred)):
            err = ctypes.get_last_error()
            if err == self.ERROR_NOT_FOUND:
                return None
            raise OSError(err, f"CredReadW failed for {target}")
        try:
            blob = ctypes.string_at(pcred.contents.CredentialBlob, pcred.contents.CredentialBlobSize)
        finally:
            _advapi32.CredFree(pcred)
        try:
            return blob.decode("utf-16-le")
        except UnicodeDecodeError:  # corrupt entry: treat as missing
            return None

    def _write(self, target: str, value: str) -> None:
        blob = value.encode("utf-16-le")
        buf = ctypes.create_string_buffer(blob, len(blob))
        cred = _CREDENTIALW()
        cred.Type = self.TYPE_GENERIC
        cred.TargetName = target
        cred.UserName = KEYRING_ACCOUNT
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = self.PERSIST_LOCAL_MACHINE  # stays on this computer, does not roam
        if not _advapi32.CredWriteW(ctypes.byref(cred), 0):
            raise OSError(ctypes.get_last_error(), f"CredWriteW failed for {target}")

    def _delete(self, target: str) -> None:
        if not _advapi32.CredDeleteW(target, self.TYPE_GENERIC, 0):
            err = ctypes.get_last_error()
            if err != self.ERROR_NOT_FOUND:
                raise OSError(err, f"CredDeleteW failed for {target}")

    def _delete_chunks(self, first: int) -> None:
        """Removes every chunk entry from `first` on. It does not trust the index, which may be
        corrupt or gone while chunks holding parts of a token are still there."""
        for i in range(first, self.MAX_CHUNKS + 1):
            self._delete(self._target(i))

    def _chunk_count(self, raw: str | None) -> int:
        index = _json_dict(raw)
        chunks = index.get("chunks") if index else None
        return chunks if type(chunks) is int and 0 < chunks <= self.MAX_CHUNKS else 0

    @staticmethod
    def _digest(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    @classmethod
    def _split(cls, value: str) -> list[str]:
        """Parts of at most CHUNK_UNITS UTF-16 code units. A character outside the Basic
        Multilingual Plane takes two units and is never cut in half."""
        parts, start, units = [], 0, 0
        for i, char in enumerate(value):
            size = 2 if ord(char) > 0xFFFF else 1
            if units + size > cls.CHUNK_UNITS:
                parts.append(value[start:i])
                start, units = i, 0
            units += size
        parts.append(value[start:])
        return parts

    @staticmethod
    @contextmanager
    def _lock():
        """Lock one byte in the user's local profile across threads and processes.

        Windows releases the lock on close or process exit. Keep the empty file
        at a stable path so all callers lock the same file.
        """
        profile = os.environ.get("LOCALAPPDATA")
        if not profile:
            raise OSError("LOCALAPPDATA is unavailable for the credential cache lock")
        directory = os.path.join(profile, "plus4u-login")
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "cache.lock"), "a+b") as lock:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)

    def read(self) -> str | None:
        with self._lock():
            raw = self._read(self._target())
            count = self._chunk_count(raw)
            if not count:
                return raw
            parts = [self._read(self._target(i)) for i in range(1, count + 1)]
            if any(p is None for p in parts):
                return None
            value = "".join(parts)
            return value if _json_dict(raw).get("sha256") == self._digest(value) else None

    def write(self, value: str) -> None:
        with self._lock():
            if len(value.encode("utf-16-le")) <= self.LIMIT_BYTES:
                new = 0
                self._write(self._target(), value)
            else:
                parts = self._split(value)
                if len(parts) > self.MAX_CHUNKS:
                    raise OSError(errno.EFBIG, "value too large for Credential Manager")
                new = len(parts)
                for i, part in enumerate(parts, 1):
                    self._write(self._target(i), part)
                self._write(self._target(), json.dumps({"chunks": new, "sha256": self._digest(value)}))
            self._delete_chunks(new + 1)

    def delete(self) -> None:
        with self._lock():
            self._delete(self._target())
            self._delete_chunks(1)


class MacKeychainStore:
    """Generic password in the user's login keychain, via Security.framework (ctypes)."""

    name = "macOS Keychain"
    ERR_NOT_FOUND = -25300

    def __init__(self) -> None:
        import ctypes as c
        self.c = c
        self.sec = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
        self.cf = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        vp, u32, cp = c.c_void_p, c.c_uint32, c.c_char_p
        self.sec.SecKeychainFindGenericPassword.argtypes = [vp, u32, cp, u32, cp, c.POINTER(u32), c.POINTER(vp), c.POINTER(vp)]
        self.sec.SecKeychainAddGenericPassword.argtypes = [vp, u32, cp, u32, cp, u32, cp, c.POINTER(vp)]
        self.sec.SecKeychainItemModifyAttributesAndData.argtypes = [vp, vp, u32, cp]
        self.sec.SecKeychainItemDelete.argtypes = [vp]
        self.sec.SecKeychainItemFreeContent.argtypes = [vp, vp]
        for fn in ("SecKeychainFindGenericPassword", "SecKeychainAddGenericPassword",
                   "SecKeychainItemModifyAttributesAndData", "SecKeychainItemDelete", "SecKeychainItemFreeContent"):
            getattr(self.sec, fn).restype = c.c_int32
        self.cf.CFRelease.argtypes = [vp]
        self.cf.CFRelease.restype = None
        self.service, self.account = KEYRING_SERVICE.encode(), KEYRING_ACCOUNT.encode()

    def _find(self, with_data: bool) -> tuple[object, bytes | None]:
        # with_data=False looks the item up without decrypting it, so no keychain prompt.
        c = self.c
        length, data, item = c.c_uint32(), c.c_void_p(), c.c_void_p()
        status = self.sec.SecKeychainFindGenericPassword(
            None, len(self.service), self.service, len(self.account), self.account,
            c.byref(length) if with_data else None, c.byref(data) if with_data else None, c.byref(item))
        if status == self.ERR_NOT_FOUND:
            return None, None
        if status:
            raise OSError(status, "SecKeychainFindGenericPassword failed")
        value = None
        if with_data:
            value = c.string_at(data, length.value)
            self.sec.SecKeychainItemFreeContent(None, data)
        return item, value

    def read(self) -> str | None:
        item, value = self._find(True)
        if item is None:
            return None
        self.cf.CFRelease(item)
        return value.decode("utf-8", "replace")

    def write(self, value: str) -> None:
        data = value.encode("utf-8")
        item, _ = self._find(False)
        if item is None:
            status = self.sec.SecKeychainAddGenericPassword(
                None, len(self.service), self.service, len(self.account), self.account, len(data), data, None)
        else:
            status = self.sec.SecKeychainItemModifyAttributesAndData(item, None, len(data), data)
            self.cf.CFRelease(item)
        if status:
            raise OSError(status, "Keychain write failed")

    def delete(self) -> None:
        item, _ = self._find(False)
        if item is not None:
            status = self.sec.SecKeychainItemDelete(item)
            self.cf.CFRelease(item)
            if status:
                raise OSError(status, "Keychain delete failed")


class SecretToolStore:
    """Linux Secret Service (GNOME Keyring, KWallet) through the secret-tool command.
    The secret always travels over stdin/stdout, never in command-line arguments."""

    name = "Secret Service (secret-tool)"

    def __init__(self, exe: str) -> None:
        self.exe = exe
        self.attrs = ["service", KEYRING_SERVICE, "account", KEYRING_ACCOUNT]

    def _run(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                [self.exe, *args, *self.attrs], input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                capture_output=True, text=True, errors="replace", timeout=SECRET_TOOL_TIMEOUT_S)
        except subprocess.SubprocessError as exc:  # e.g. TimeoutExpired on an unanswered unlock prompt
            raise OSError(errno.EIO, f"secret-tool {args[0]} failed: {exc}") from None

    def _check(self, result: subprocess.CompletedProcess, action: str) -> None:
        if result.returncode:
            raise OSError(result.returncode, f"secret-tool {action} failed: {printable(result.stderr) or 'no detail'}")

    def read(self) -> str | None:
        result = self._run("lookup")
        if result.returncode == 1 and not result.stderr.strip():
            return None  # not found
        self._check(result, "lookup")
        return result.stdout or None

    def write(self, value: str) -> None:
        size = len(value.encode("utf-8"))
        if size > SECRET_TOOL_MAX_BYTES:
            # Storing it would keep a cut value. Clear the older entry, which may belong to
            # another identity, so that it is not returned in place of this sign-in.
            message = f"secret-tool stores at most {SECRET_TOOL_MAX_BYTES} bytes; the value has {size}"
            try:
                self.delete()
            except OSError as exc:
                message += f"; the older entry could not be deleted ({exc})"
            raise OSError(errno.EFBIG, message)
        self._check(self._run("store", "--label=plus4u-login token", stdin=value), "store")

    def delete(self) -> None:
        result = self._run("clear")
        if result.returncode == 1 and not result.stderr.strip():
            return  # nothing to clear
        self._check(result, "clear")


def _uses_secret_tool() -> bool:
    """True where the secret store is reached through the secret-tool command (Linux, other Unixes)."""
    return os.name != "nt" and sys.platform != "darwin"


def open_store():
    """The platform's secret store, or None when there is none."""
    try:
        if os.name == "nt":
            return WindowsStore()
        if sys.platform == "darwin":
            return MacKeychainStore()
    except (OSError, AttributeError) as exc:
        eprint(f"Warning: the OS secret store is not usable ({exc}).")
        return None
    exe = shutil.which("secret-tool")
    return SecretToolStore(exe) if exe else None


# --------------------------------------------------------------------------------------
# Token helpers and cache
# --------------------------------------------------------------------------------------

def _json_dict(raw: str | bytes | None) -> dict | None:
    try:
        value = json.loads(raw or "")
    except (ValueError, RecursionError):  # not JSON, or nested too deeply to parse
        return None
    return value if isinstance(value, dict) else None


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# header.payload.signature in base64url without padding (RFC 7515); the signature may be empty.
# Nothing else may reach the caller's pipe: no white space, no control characters.
_JWT = re.compile(r"[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]*")


def jwt_claims(token: str) -> dict:
    match = _JWT.fullmatch(token)
    try:
        payload = match.group(1) if match else ""
        claims = _json_dict(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))) if match else None
    except ValueError:
        claims = None
    if claims is None:
        raise LoginError("The token is not a valid JWT")
    return claims


def read_cache(store) -> dict | None:
    """{"token", "expiresAt", "uuIdentity"} if a usable token for this provider is cached, else None."""
    try:
        cached = _json_dict(store.read())
    except OSError as exc:
        eprint(f"Warning: cannot read the token cache ({store.name}): {exc}")
        return None
    if not cached or cached.get("version") != 2:
        return None  # older entries predate mandatory PKCE and ID token expiry checks
    if cached.get("provider") != OIDC_URI or cached.get("client") != OIDC_CLIENT_ID:
        return None  # nothing cached, or cached for another provider / client
    token, expires = cached.get("token"), cached.get("expiresAt")
    if not isinstance(token, str) or not isinstance(expires, str):
        return None
    try:
        expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        claims = jwt_claims(token)
    except (ValueError, LoginError):
        return None
    if expiry.tzinfo is None or (expiry - datetime.now(timezone.utc)).total_seconds() <= TOKEN_BUFFER_S:
        return None
    return {"token": token, "expiresAt": expiry, "uuIdentity": claims.get("uuidentity")}


def write_cache(store, token: str, expiry: datetime) -> None:
    value = {"version": 2, "token": token, "expiresAt": iso(expiry), "provider": OIDC_URI, "client": OIDC_CLIENT_ID}
    try:
        store.write(json.dumps(value, separators=(",", ":")))
    except OSError as exc:
        eprint(f"Warning: the token was not cached ({store.name}): {exc}")


# --------------------------------------------------------------------------------------
# OIDC over HTTPS (system certificate store, redirects refused)
# --------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None  # a 3xx becomes an HTTPError instead of silently leaving HTTPS


_OPENER = urllib.request.build_opener(_NoRedirect)


def _error_summary(raw: bytes) -> str:
    """Only error codes from an error response, never its echoed input values."""
    body = _json_dict(raw)
    if body is None:
        return ""
    codes = [body["error"]] if isinstance(body.get("error"), str) else []
    if isinstance(body.get("uuAppErrorMap"), dict):
        codes += list(body["uuAppErrorMap"])
    return f" ({printable(', '.join(codes))})" if codes else ""


def http_json(url: str, body: dict | None = None) -> dict:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise LoginError(f"Refusing non-HTTPS OIDC endpoint: {url}")
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        with _OPENER.open(urllib.request.Request(url, data=data, headers=headers), timeout=HTTP_TIMEOUT_S) as resp:
            result = _json_dict(resp.read())
    except urllib.error.HTTPError as exc:
        with exc:  # closes the response
            summary = _error_summary(exc.read())
        raise LoginError(f"HTTP {exc.code} from {parsed.netloc}{summary}") from None
    except (OSError, http.client.HTTPException) as exc:  # URLError, timeouts, dropped connections
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        raise LoginError(f"Cannot reach {parsed.netloc}: {printable(str(reason))}") from None
    if result is None:
        raise LoginError(f"Unexpected response from {parsed.netloc}")
    return result


def get_metadata() -> dict:
    meta = http_json(f"{OIDC_URI}/.well-known/openid-configuration")
    issuer = meta.get("issuer")
    if not isinstance(issuer, str) or issuer.rstrip("/") != OIDC_URI:
        raise LoginError("OIDC metadata names another issuer than PLUS4U_OIDC_URI")
    for key in ("authorization_endpoint", "token_endpoint"):
        if not isinstance(meta.get(key), str) or urllib.parse.urlsplit(meta[key]).scheme != "https":
            raise LoginError(f"OIDC metadata has no HTTPS {key}")
    return meta


# --------------------------------------------------------------------------------------
# Loopback callback: 127.0.0.1 and ::1 on the same port, exclusive bind
# --------------------------------------------------------------------------------------

class _Callback:
    def __init__(self, state: str):
        self.state = state.encode("ascii")
        self.code: str | None = None
        self.error: str | None = None
        self.done = threading.Event()
        self.lock = threading.Lock()


class _LoopbackServer(http.server.ThreadingHTTPServer):
    # Threaded (daemon threads), so an idle browser preconnect cannot block the callback.
    allow_reuse_address = False    # HTTPServer defaults to True; on Windows that lets others share the port
    callback: _Callback

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: nobody else may bind this port
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # HTTPServer.server_bind() would also call socket.getfqdn(), a reverse DNS lookup that
        # can stall for a minute on some networks (seen on macOS). The name is never used here.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


class _LoopbackServer6(_LoopbackServer):
    address_family = socket.AF_INET6


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    server: _LoopbackServer
    timeout = 10  # seconds per connection

    def log_message(self, *_args) -> None:  # the request line holds the code: never log it
        pass

    def version_string(self) -> str:  # the default Server header names the Python version
        return "plus4u-login"

    def _reply(self, status: int, text: str) -> None:
        body = f"<html><body><h2>{text}</h2></body></html>".encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path, _, query = self.path.partition("?")
        if path != "/":
            self._reply(404, "Not found")
            return
        cb = self.server.callback
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        states = params.get("state", [])
        if len(states) != 1 or not hmac.compare_digest(states[0].encode("utf-8"), cb.state):
            self._reply(400, "Invalid OAuth state")
            return
        codes = params.get("code", [])
        with cb.lock:
            if cb.done.is_set():
                status, text = 404, "Not found"
            elif len(codes) == 1 and codes[0].strip():
                cb.code = codes[0]
                status, text = 200, "Login successful. You can close this window."
            elif "error" in params or "uuAppErrorMap" in params:
                detail = " ".join(params[k][0] for k in ("error", "error_description", "uuAppErrorMap") if k in params)
                cb.error = f"Sign-in failed: {printable(detail)}"
                status, text = 400, "Authentication failed"
            else:
                status, text = 400, "Missing authorization result"
            if cb.code or cb.error:
                cb.done.set()
        # Replied only after the result is recorded: a browser that hangs up early cannot lose it.
        self._reply(status, text)


def start_callback(state: str) -> tuple[int, _Callback, list[_LoopbackServer]]:
    """Listens on 127.0.0.1 and, when IPv6 exists, ::1 on the same port, so no other local
    user can take the ::1 side of http://localhost:<port> and receive the code."""
    cb = _Callback(state)
    for _ in range(10):
        v4 = _LoopbackServer(("127.0.0.1", 0), _CallbackHandler)
        port = v4.server_address[1]
        try:
            servers = [v4, _LoopbackServer6(("::1", port), _CallbackHandler)]
        except OSError as exc:
            if exc.errno in (errno.EADDRINUSE, errno.EACCES) or getattr(exc, "winerror", None) in (10048, 10013):
                v4.server_close()  # ::1:<port> is taken by someone else: pick another port
                continue
            servers = [v4]  # no IPv6 loopback on this machine
        for srv in servers:
            srv.callback = cb
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return port, cb, servers
    raise LoginError("Could not reserve a loopback port for the sign-in callback")


def stop_callback(servers: list[_LoopbackServer]) -> None:
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _has_gui() -> bool:
    """On Linux and other Unixes, a browser can only be opened inside a graphical session;
    without one, webbrowser falls back to console browsers that take over the terminal."""
    if os.name == "nt" or sys.platform == "darwin":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


_BROWSER_SCRIPT = "import sys, webbrowser; sys.exit(0 if webbrowser.open(sys.argv[1]) else 1)"


def _open_browser_quietly(url: str) -> None:
    """Only the launcher and its browser inherit the null streams."""
    try:
        subprocess.run([sys.executable, "-I", "-c", _BROWSER_SCRIPT, url],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        # The URL is already on stderr and the callback can still be completed manually.
        eprint(f"Browser launcher unavailable ({type(exc).__name__}); open the sign-in URL above.")


def browser_login(open_browser: bool = True, timeout_s: int = 300) -> dict:
    """Interactive sign-in. Returns {"token", "expiresAt": datetime}."""
    meta = get_metadata()
    # PKCE (RFC 7636, S256): the client secret is public, so without it anyone who sees the
    # authorization code could redeem it.
    methods = meta.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise LoginError("OIDC provider must advertise PKCE S256")
    verifier = secrets.token_urlsafe(64)
    port, cb, servers = start_callback(secrets.token_hex(16))
    redirect_uri = f"http://localhost:{port}"
    try:
        query = {
            "client_id": OIDC_CLIENT_ID,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": OIDC_SCOPE,
            "state": cb.state.decode("ascii"),
        }
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        query["code_challenge"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        query["code_challenge_method"] = "S256"
        endpoint = meta["authorization_endpoint"]  # may already carry a query (RFC 6749, 3.1)
        auth_url = endpoint + ("&" if "?" in endpoint else "?") + urllib.parse.urlencode(query)
        eprint("Sign in to Plus4U in the browser. If no browser opened, open this URL:")
        eprint(auth_url)
        if open_browser and _has_gui():
            _open_browser_quietly(auth_url)
        # Short steps keep Ctrl+C responsive: on Windows, older Python versions cannot
        # interrupt one long wait on a lock.
        deadline = time.monotonic() + timeout_s
        while not cb.done.wait(min(0.2, max(0.0, deadline - time.monotonic()))):
            if time.monotonic() >= deadline:
                raise LoginError("Browser login timed out")
        if cb.error or not cb.code:
            raise LoginError(cb.error or "No authorization code received")
        code = cb.code
    finally:
        stop_callback(servers)

    grant = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": OIDC_CLIENT_ID,
        "client_secret": OIDC_CLIENT_SECRET,
        "scope": OIDC_SCOPE,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }
    response = http_json(meta["token_endpoint"], grant)
    token = response.get("id_token") or response.get("access_token")
    if not isinstance(token, str) or not token:
        raise LoginError("Authentication failed - no token in the token response")
    claims = jwt_claims(token)
    if response.get("id_token"):
        # An id_token must name its issuer and the client it was issued for (OpenID Connect
        # Core 3.1.3.7). An access_token used as a fallback carries no such guarantee.
        iss, aud = claims.get("iss"), claims.get("aud")
        if not isinstance(iss, str) or iss.rstrip("/") != OIDC_URI:
            raise LoginError("The token was issued by another issuer than PLUS4U_OIDC_URI")
        if aud != OIDC_CLIENT_ID and not (isinstance(aud, list) and OIDC_CLIENT_ID in aud):
            raise LoginError("The token was issued for another client than PLUS4U_OIDC_CLIENT_ID")
        if type(claims.get("exp")) not in (int, float):
            raise LoginError("The ID token must contain a numeric exp claim")
    now = datetime.now(timezone.utc)
    try:
        # The earliest of the known expiries: expires_in may describe the access token, not the id_token.
        candidates = []
        if isinstance(response.get("expires_in"), (int, float)):
            candidates.append(now + timedelta(seconds=response["expires_in"]))
        if isinstance(claims.get("exp"), (int, float)):
            candidates.append(datetime.fromtimestamp(claims["exp"], timezone.utc))
        expiry = min(candidates) if candidates else now + timedelta(seconds=DEFAULT_TOKEN_EXPIRY_S)
    except (OverflowError, ValueError, OSError):
        raise LoginError("The token has an invalid expiry") from None
    if expiry <= now:
        raise LoginError("Received an already expired token")
    _require_remaining_lifetime(expiry)
    eprint(f"Signed in as {printable(str(claims.get('uuidentity')))}, token valid until {iso(expiry)}.")
    return {"token": token, "expiresAt": expiry}


# --------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------

def _require_remaining_lifetime(expiry: datetime) -> None:
    if (expiry - datetime.now(timezone.utc)).total_seconds() <= TOKEN_BUFFER_S:
        raise LoginError("The token has less than five minutes of usable lifetime remaining")


def get_token(force: bool = False, use_cache: bool = True, open_browser: bool = True, timeout_s: int = 300) -> str:
    """A Plus4U token valid for at least 5 more minutes: from the OS cache, or by signing in.
    Raises LoginError when no token can be obtained."""
    store = open_store() if use_cache else None
    if use_cache and store is None:
        hint = " Install secret-tool to cache it." if _uses_secret_tool() else ""
        eprint(f"Warning: no OS secret store found; the token is not cached.{hint}")
    if store and not force:
        cached = read_cache(store)
        if cached:
            return cached["token"]
    result = browser_login(open_browser, timeout_s)
    if store:
        write_cache(store, result["token"], result["expiresAt"])
    _require_remaining_lifetime(result["expiresAt"])  # the store may wait for an unlock prompt
    return result["token"]


# --------------------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------------------

def _stdout_is_pipe() -> bool:
    try:
        mode = os.fstat(sys.stdout.fileno()).st_mode
    except (AttributeError, OSError, ValueError):  # no stdout at all (None), or one without a descriptor
        return False
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)  # Node.js uses sockets for child stdio on Unix


def cmd_token(args: argparse.Namespace) -> int:
    if not _stdout_is_pipe():
        eprint("Refusing to write the token: stdout must be a pipe read by your application, not a terminal "
               "or a file. Use e.g. TOKEN=$(python plus4u_login.py token), or call get_token() from Python.")
        return 2
    token = get_token(force=args.force, use_cache=not args.no_cache,
                      open_browser=not args.no_browser, timeout_s=args.timeout)
    sys.stdout.write(token)
    sys.stdout.flush()
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    store = open_store()
    cached = read_cache(store) if store else None
    info = {
        "authenticated": bool(cached),
        "uuIdentity": cached["uuIdentity"] if cached else None,
        "expiresAt": iso(cached["expiresAt"]) if cached else None,
        "store": store.name if store else None,
    }
    print(json.dumps(info, indent=2))
    return 0 if cached else 1


def cmd_logout(_args: argparse.Namespace) -> int:
    store = open_store()
    if store is None:
        raise LoginError("Cannot confirm token removal: OS secret store unavailable")
    store.delete()
    eprint("Cached token removed")
    return 0


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone interactive Plus4U login (stdlib only).")
    parser.add_argument("--version", action="version", version=f"plus4u-login {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p_token = sub.add_parser("token", help="write a valid token to stdout (pipe only); signs in if needed")
    p_token.add_argument("--force", action="store_true", help="sign in even if a valid token is cached")
    p_token.add_argument("--no-cache", action="store_true", help="neither read nor store the OS cache")
    p_token.add_argument("--no-browser", action="store_true", help="only print the sign-in URL")
    p_token.add_argument("--timeout", type=_positive_int, default=300, help="seconds to wait for the browser callback")
    p_token.set_defaults(func=cmd_token)
    sub.add_parser("status", help="show the cached sign-in (never prints the token)").set_defaults(func=cmd_status)
    sub.add_parser("logout", help="remove the cached token").set_defaults(func=cmd_logout)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except LoginError as exc:
        eprint(f"Error: {exc}")
    except (OSError, ValueError, OverflowError, http.client.HTTPException) as exc:
        eprint(f"Error: {type(exc).__name__}: {printable(str(exc))}")
    except KeyboardInterrupt:
        eprint("Cancelled")
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
