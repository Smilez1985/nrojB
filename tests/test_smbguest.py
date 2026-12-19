"""smbguest: anonymous SMB session and share list - read from smbclient's answer.

Runs without a test framework: python3 tests/test_smbguest.py

smbclient is replaced by stand-in scripts: what is checked is how its exit
code and output become the three outcomes (allowed / refused / not
determined), not Samba's protocol.
"""

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import smbguest  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def fake(tmp, name, code, output):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as datei:
        datei.write("#!/bin/sh\ncat <<'EOF'\n" + output + "\nEOF\nexit " + str(code) + "\n")
    os.chmod(path, 0o755)
    return path


def test_parse_shares():
    print("Share list")
    failures = 0
    text = ("Disk|public|Public share\n"
            "Disk|IPC$|IPC Service (Samba)\n"
            "Print|printer|Laser\n"
            "Disk|a\\|b|embedded\n")
    shares = smbguest.parse_shares(text)
    failures += check(shares == ["public", "printer", "a|b"],
                      f"Disk and Print shares are named, IPC$ is not: {shares}")
    failures += check(smbguest.parse_shares("") == [], "empty output lists nothing")
    return failures


def test_allowed():
    print("Anonymous session accepted")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = fake(tmp, "smbclient-ok", 0,
                    "Disk|public|Public share\nDisk|IPC$|IPC Service")
        result = smbguest.probe("192.0.2.1", binary=path)
    failures += check(result["guest"] is True and result["tool"] is True,
                      f"accepted session is recognised: {result}")
    failures += check(result["shares"] == ["public"], "the share name is kept")
    lines = smbguest.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "guest login is allowed" in lines[0]["text"]
                      and "public" in lines[0]["text"],
                      "the finding names guest access and the share")
    failures += check("was not tested" in lines[0]["text"],
                      "and says the contents were not looked at")
    return failures


def test_refused():
    print("Anonymous session refused")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = fake(tmp, "smbclient-no", 1,
                    "session setup failed: NT_STATUS_ACCESS_DENIED")
        result = smbguest.probe("192.0.2.1", binary=path)
    failures += check(result["guest"] is False, f"refusal is recognised: {result}")
    lines = smbguest.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "ok",
                      "a refusal is recorded as ok")
    return failures


def test_unanswered_and_missing():
    print("Nothing measured")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        refused = fake(tmp, "smbclient-net", 1,
                       "do_connect: Connection to 192.0.2.1 failed (Error NT_STATUS_CONNECTION_REFUSED)")
        result = smbguest.probe("192.0.2.1", binary=refused)
    failures += check(result["guest"] is None, f"a network error is no verdict: {result}")
    lines = smbguest.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "could not be determined" in lines[0]["text"],
                      "and the finding says so instead of ok")

    missing = smbguest.probe("192.0.2.1", binary="")
    failures += check(missing["tool"] is False and missing["guest"] is None,
                      "a missing smbclient is flagged")
    lines = smbguest.findings(missing)
    failures += check(len(lines) == 1 and "not installed" in lines[0]["text"]
                      and lines[0]["severity"] == "notice",
                      "the finding names the missing tool")
    return failures


def main():
    print("=== SMB guest login")
    failures = 0
    for test in (test_parse_shares, test_allowed, test_refused,
                 test_unanswered_and_missing):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
