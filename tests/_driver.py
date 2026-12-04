"""Runs plus4u_login.main() in a child process with the browser sign-in mocked.

Usage: python _driver.py <mode> <cli args...>
  mode "plain": the fake sign-in returns a token immediately.
  mode "noisy": the fake sign-in also starts a fake browser through the real
                _open_browser_quietly(): one child prints junk, another lingers.
The test service name comes from PLUS4U_LOGIN_TEST_SERVICE.
"""
import base64
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import plus4u_login as m  # noqa: E402

m.KEYRING_SERVICE = os.environ["PLUS4U_LOGIN_TEST_SERVICE"]
mode = sys.argv[1]


def fake_browser(_url):
    subprocess.Popen([sys.executable, "-c", "import sys; print('JUNK OUT'); sys.stderr.write('JUNK ERR')"]).wait()
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])  # a browser that stays open


def fake_login(open_browser=True, timeout_s=300):
    sys.stderr.write("FAKE-LOGIN\n")
    if mode == "noisy":
        m.webbrowser.open = fake_browser
        m._open_browser_quietly("https://example.invalid/")
    exp = datetime.now(timezone.utc) + timedelta(hours=1)

    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()

    token = enc({"alg": "none"}) + "." + enc({"uuidentity": "1-2345-1", "exp": int(exp.timestamp())}) + ".sig"
    return {"token": token, "expiresAt": exp}


m.browser_login = fake_login
sys.exit(m.main(sys.argv[2:]))
