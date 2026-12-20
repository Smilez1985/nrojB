"""The web address on the display: what the user types into the browser.

Runs without a test framework: python3 tests/test_webaddr.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import webaddr  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def test_address():
    failures = 0
    failures += check(webaddr.web_address(["192.168.178.148"]) == "http://192.168.178.148:8000",
                      "the local IPv4 with the web port")
    failures += check(webaddr.web_address(["127.0.0.1", "10.8.0.5", "192.168.178.148"])
                      == "http://10.8.0.5:8000",
                      "loopback is skipped, the first of the rest is taken")
    failures += check(webaddr.web_address([]) == "http://localhost:8000",
                      "no address -> localhost, not an empty string")
    failures += check(webaddr.web_address(["192.0.2.7"], port=8080) == "http://192.0.2.7:8080",
                      "the port can be passed")
    return failures


def test_wiring():
    failures = 0
    with open(os.path.join(ROOT, "display.py"), encoding="utf-8") as datei:
        display = datei.read()
    with open(os.path.join(ROOT, "webapp.py"), encoding="utf-8") as datei:
        webapp = datei.read()
    failures += check("self.web_address()" in display
                      and "draw.text((int(2 * self.scale_factor_x), int(238" in display,
                      "the display draws the address in the bottom line")
    failures += check('"web",' in display and "self.web_address()," in display,
                      "the address is part of the frame signature")
    failures += check("from webaddr import WEB_PORT" in webapp
                      and "port=WEB_PORT" in webapp,
                      "the web server uses the same port constant")
    failures += check("avatar_size" in display and "bild.resize((groesse, groesse))" in display,
                      "the avatar is scaled to the reserved height")
    failures += check("int(237 * self.scale_factor_y)" not in display,
                      "no counter text is drawn in the URL line")
    return failures


def main():
    print("=== Web address on the display")
    failures = 0
    for test in (test_address, test_wiring):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
