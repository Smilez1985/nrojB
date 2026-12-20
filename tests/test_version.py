"""VERSION in the repository root is the truth for the version number.

Runs without a test framework: python3 tests/test_version.py
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import report  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def test_version_file():
    failures = 0
    path = os.path.join(ROOT, "VERSION")
    with open(path, encoding="utf-8") as datei:
        inhalt = datei.read().strip()
    failures += check(bool(re.fullmatch(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?", inhalt)),
                      f"VERSION is a version number: {inhalt!r}")
    failures += check(report.repo_version() == inhalt,
                      "report.repo_version reads the same value")
    bericht = report.bericht_bauen({"gruppen": [], "zaehlung": {}}, {"hosts": []})
    failures += check(inhalt in bericht["werkzeug"],
                      f"the report names the version from VERSION: {bericht['werkzeug']}")
    return failures


def main():
    print("=== Version")
    failures = test_version_file()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
