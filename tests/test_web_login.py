"""Changing the web login password from the web interface.

Runs without a test framework: python3 tests/test_web_login.py

config/local.json stays the one source of truth; the route checks the current
password again, validates the new one and touches no other key.
"""

import io
import json
import os
import stat
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import utils  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


class FakeHandler:
    def __init__(self, body=b"", headers=None):
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.headers = headers if headers is not None else {"Content-Length": str(len(body))}
        self.code = None

    def send_response(self, code):
        self.code = code

    def send_header(self, *args):
        pass

    def end_headers(self):
        pass


def aufbau(tmp, alt="altpass123"):
    pfad = os.path.join(tmp, "local.json")
    with open(pfad, "w", encoding="utf-8") as datei:
        json.dump({"web_auth_enabled": True, "web_auth_user": "nrojb",
                   "web_auth_password": alt}, datei)
    shared = types.SimpleNamespace(
        config={"web_auth_enabled": True, "web_auth_user": "nrojb",
                "web_auth_password": alt},
        local_config_json=pfad, _lokal={"web_auth_user": "nrojb"})

    class _Log:
        def info(self, *a):
            pass

        def error(self, *a):
            pass

        def warning(self, *a):
            pass

    w = utils.WebUtils.__new__(utils.WebUtils)
    w.shared_data = shared
    w.logger = _Log()
    return w, pfad, shared


def ruf(w, current, neu, confirm=None):
    daten = {"current": current, "new": neu,
             "confirm": neu if confirm is None else confirm}
    koerper = json.dumps(daten).encode()
    antwort = FakeHandler(koerper)
    w.change_password(antwort)
    return antwort.code, json.loads(antwort.wfile.getvalue().decode())


def test_wrong_current():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        w, pfad, shared = aufbau(tmp)
        code, daten = ruf(w, "falsch1234", "neuespasswort1")
        with open(pfad, encoding="utf-8") as datei:
            gespeichert = json.load(datei)
    failures += check(code == 403, f"wrong current password is refused (HTTP {code})")
    failures += check(daten.get("status") == "error", "and says error")
    failures += check(gespeichert["web_auth_password"] == "altpass123",
                      "the stored password is untouched")
    return failures


def test_validation():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        w, _pfad, shared = aufbau(tmp)
        code, _ = ruf(w, "altpass123", "kurz")
        failures += check(code == 400, f"short password refused (HTTP {code})")
        code, _ = ruf(w, "altpass123", "neuespasswort1", confirm="anderespasswort")
        failures += check(code == 400, f"mismatched repeat refused (HTTP {code})")
        code, _ = ruf(w, "altpass123", "altpass123")
        failures += check(code == 400, f"same password refused (HTTP {code})")
        shared.config["web_auth_user"] = "administrator"
        code, daten = ruf(w, "altpass123", "administrator")
        failures += check(code == 400 and "user name" in daten.get("message", ""),
                          f"password equal to user name refused (HTTP {code})")
    return failures


def test_success_writes_local_json():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        w, pfad, shared = aufbau(tmp)
        code, daten = ruf(w, "altpass123", "neuespasswort1")
        with open(pfad, encoding="utf-8") as datei:
            gespeichert = json.load(datei)
        modus = stat.S_IMODE(os.stat(pfad).st_mode)
    failures += check(code == 200 and daten.get("status") == "success",
                      f"change accepted (HTTP {code})")
    failures += check(gespeichert.get("web_auth_password") == "neuespasswort1",
                      "the new password is in local.json")
    failures += check(gespeichert.get("web_auth_user") == "nrojb"
                      and gespeichert.get("web_auth_enabled") is True,
                      "other local keys are kept")
    failures += check(shared.config.get("web_auth_password") == "neuespasswort1"
                      and shared._lokal.get("web_auth_password") == "neuespasswort1",
                      "the running config uses it from the next request on")
    failures += check(modus == 0o600, f"local.json is private (mode {oct(modus)})")
    return failures


def test_wiring():
    failures = 0
    with open(os.path.join(ROOT, "webapp.py"), encoding="utf-8") as datei:
        webapp = datei.read()
    with open(os.path.join(ROOT, "web", "config.html"), encoding="utf-8") as datei:
        html = datei.read()
    with open(os.path.join(ROOT, "web", "scripts", "config.js"), encoding="utf-8") as datei:
        js = datei.read()
    failures += check("'/config/password'" in webapp and "change_password(self)" in webapp,
                      "the route exists in do_POST (behind the auth check)")
    failures += check('id="login-current"' in html and "changeLogin()" in html, "form is on the config page")
    failures += check("fetch('/config/password'" in js, "the page posts to the route")
    return failures


def main():
    print("=== Web login password")
    failures = 0
    for test in (test_wrong_current, test_validation, test_success_writes_local_json,
                 test_wiring):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
