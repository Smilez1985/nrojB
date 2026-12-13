"""nsecheck: nmap's safe scripts as a measurement, not as a verdict.

Runs without a test framework:  python3 tests/test_nsecheck.py

No real nmap runs here (the sandbox has none, and a test that needs a network is
not a test). Three things are checked:

  * the command line - fixed script list, `safe` only, nothing guessed,
  * reading the XML (the structure comes from a real run on 2026-12-13),
  * the verdict: weak algorithms, missing strict-kex, a clean service, a missing
    tool.
"""

import os
import stat
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import nsecheck  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


XML_HEAD = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" method="table" conf="3"/>
<script id="ssh2-enum-algos" output="...">
<table key="kex_algorithms">{kex}</table>
<table key="server_host_key_algorithms">{hostkey}</table>
<table key="encryption_algorithms">{cipher}</table>
<table key="mac_algorithms">{mac}</table>
</script></port></ports></host></nmaprun>
'''


def xml(kex=(), hostkey=(), cipher=(), mac=()):
    elems = lambda values: "".join(f"<elem>{v}</elem>" for v in values)  # noqa: E731
    return XML_HEAD.format(kex=elems(kex), hostkey=elems(hostkey),
                           cipher=elems(cipher), mac=elems(mac))


def _result(kex=(), hostkey=(), cipher=(), mac=()):
    data = nsecheck.parse(xml(kex, hostkey, cipher, mac))
    return {"host": "192.0.2.11", "port": 22, "reachable": True, "error": "",
            "tool": True, "algos": data["scripts"]["ssh2-enum-algos"]}


def test_command_is_fixed_and_safe():
    """The command line contains only the scripts we picked."""
    failures = 0
    line = nsecheck.command("192.0.2.11", 22)
    failures += check(line[0] == "nmap", "nmap is called")
    failures += check(line[line.index("--script") + 1] == "ssh2-enum-algos",
                      "exactly that one script, no category")
    failures += check(not any("vuln" in part or "brute" in part for part in line),
                      "no 'vuln', no 'brute' in the line")
    failures += check(line[-1] == "192.0.2.11" and "-oX" in line,
                      "target at the end, XML on stdout")
    return failures


def test_weak_algorithms_are_named():
    """SHA-1 KEX and ssh-rsa are a statement, not noise."""
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "diffie-hellman-group14-sha1",
             "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-rsa", "ssh-ed25519"],
        cipher=["aes128-ctr"],
        mac=["hmac-sha2-256"]))
    text = " ".join(line["text"] for line in lines)
    failures += check("diffie-hellman-group14-sha1" in text, "weak KEX is named")
    failures += check("ssh-rsa" in text, "weak host key is named")
    failures += check(all(line["severity"] == "notice" for line in lines),
                      "as a notice, not an alarm")
    return failures


def test_missing_strict_kex():
    """Without strict-kex Terrapin stays possible - that belongs in the report."""
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256"], hostkey=["ssh-ed25519"],
        cipher=["chacha20-poly1305@openssh.com"], mac=["hmac-sha2-256"]))
    failures += check(any("Terrapin" in line["text"] for line in lines),
                      "Terrapin is named")
    return failures


def test_clean_service_is_an_ok():
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"], cipher=["chacha20-poly1305@openssh.com"],
        mac=["hmac-sha2-256"]))
    failures += check(len(lines) == 1 and lines[0]["severity"] == "ok",
                      "exactly one line, and it is 'ok'")
    return failures


def test_missing_tool_is_a_finding():
    failures = 0
    old = nsecheck.shutil.which
    nsecheck.shutil.which = lambda *a, **k: None
    try:
        lines = nsecheck.findings({"reachable": False})
    finally:
        nsecheck.shutil.which = old
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice",
                      "a missing nmap yields a notice, not silence")
    failures += check("not installed" in lines[0]["text"],
                      "and the text says why")
    return failures


def test_call_through_a_real_program():
    """Starts a stand-in nmap: the call path including XML reading works."""
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml(kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                             hostkey=["ssh-ed25519"],
                             cipher=["chacha20-poly1305@openssh.com"],
                             mac=["hmac-sha2-256"]))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe("192.0.2.11", timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"], "the result is readable")
    failures += check("ssh2-enum-algos" in arguments, "the script was on the line")
    failures += check(result["algos"].get("kex_algorithms") ==
                      ["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                      "the KEX list arrives complete")
    return failures


def main():
    print("=== nmap scripts as a measurement")
    failures = 0
    for test in (test_command_is_fixed_and_safe, test_weak_algorithms_are_named,
                 test_missing_strict_kex, test_clean_service_is_an_ok,
                 test_missing_tool_is_a_finding, test_call_through_a_real_program):
        print(f"--- {test.__name__}")
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
