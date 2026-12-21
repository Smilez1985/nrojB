"""snmpcheck: one SNMP read with the default community "public".

Runs without a test framework: python3 tests/test_snmpcheck.py

snmpget is replaced by stand-in scripts: checked is how its output and exit
code become the three outcomes (answers / no answer / tool missing).
"""

import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import snmpcheck  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def fake(tmp, name, code, output):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as datei:
        datei.write("#!/bin/sh\ncat <<'EOF'\n" + output + "\nEOF\nexit " + str(code) + "\n")
    os.chmod(path, 0o755)
    return path


ANSCHEIN = (".1.3.6.1.2.1.1.1.0 = STRING: Linux nas 5.10.60-qnap #2 SMP armv7l\n"
            ".1.3.6.1.2.1.1.5.0 = STRING: nas")


def test_parse():
    print("Parse snmpget -On output")
    failures = 0
    values = snmpcheck.parse(ANSCHEIN)
    failures += check(values["sys_descr"] == "Linux nas 5.10.60-qnap #2 SMP armv7l",
                      "sysDescr is read")
    failures += check(values["sys_name"] == "nas", "sysName is read")
    failures += check(snmpcheck.parse("") == {}, "empty output gives no values")
    failures += check(snmpcheck.parse("No Such Object available") == {},
                      "an error line is not a value")
    return failures


def test_answers_with_public():
    print("SNMP answers with the default community")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = fake(tmp, "snmpget-ok", 0, ANSCHEIN)
        result = snmpcheck.probe("192.0.2.1", binary=path)
    failures += check(result["reachable"] and result["tool"], f"answer recognised: {result}")
    lines = snmpcheck.findings(result)
    failures += check(len(lines) == 1 and lines[0]["check"] == "snmp"
                      and lines[0]["severity"] == "notice"
                      and "public" in lines[0]["text"]
                      and "Linux nas" in lines[0]["text"]
                      and "nas" in lines[0]["text"],
                      "finding names the default community and the device")
    return failures


def test_no_answer():
    print("No answer is named, not hidden")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = fake(tmp, "snmpget-timeout", 1,
                    "Timeout: No Response from 192.0.2.1:161.")
        result = snmpcheck.probe("192.0.2.1", binary=path, timeout=1)
    failures += check(not result["reachable"], "a timeout is no answer")
    lines = snmpcheck.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "Timeout" in lines[0]["text"]
                      and "nothing about other communities" in lines[0]["text"],
                      "the finding says what silence means")
    missing = snmpcheck.probe("192.0.2.1", binary="")
    failures += check(missing["tool"] is False, "a missing snmpget is flagged")
    lines = snmpcheck.findings(missing)
    failures += check("snmpget is not installed" in lines[0]["text"]
                      and lines[0]["severity"] == "notice",
                      "and the finding names the tool")
    return failures


def test_wiring():
    print("Checker wiring")
    failures = 0
    with open(os.path.join(ROOT, "checker.py"), encoding="utf-8") as datei:
        text = datei.read()
    failures += check('SNMP_PORT = "161"' in text and "snmpcheck.probe(" in text,
                      "checker asks snmpcheck for port 161")
    return failures


def main():
    print("=== SNMP default community")
    failures = 0
    for test in (test_parse, test_answers_with_public, test_no_answer, test_wiring):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
