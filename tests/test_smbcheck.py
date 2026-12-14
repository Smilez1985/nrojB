"""SMB negotiation: what is read from the answer - and what follows from it.

Runs without a test framework: python3 tests/test_smbcheck.py

The network part needs a real SMB server; what is checked here is the parsing of
fixed and self-built answers. Three things matter: the three states are told
apart (required / possible / none), and nonsense never passes as "no signing".
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import smbcheck  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def answer(security_mode=0x01, dialect=0x0210, status=0):
    """Build an SMB2-NEGOTIATE answer the way a server would send it."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<H", header, 12, 0)        # NEGOTIATE
    struct.pack_into("<I", header, 8, status)
    body = bytearray(6)
    struct.pack_into("<H", body, 0, 65)          # StructureSize of the answer
    struct.pack_into("<H", body, 2, security_mode)
    struct.pack_into("<H", body, 4, dialect)
    payload = bytes(header) + bytes(body)
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def test_packet():
    print("Request packet")
    packet = smbcheck._negotiate_packet()
    failures = 0
    failures += check(packet[4:8] == b"\xfeSMB", "SMB2 marker in the packet")
    failures += check(packet[4 + 12:4 + 14] == b"\x00\x00", "Command is NEGOTIATE")
    length = int.from_bytes(packet[1:4], "big")
    failures += check(len(packet) == length + 4, "NetBIOS length matches the payload")
    return failures


def test_three_states():
    print("Three states of signing")
    failures = 0
    required = smbcheck.parse_answer(answer(security_mode=0x03))
    possible = smbcheck.parse_answer(answer(security_mode=0x01))
    none = smbcheck.parse_answer(answer(security_mode=0x00))
    failures += check(required["signing"] == "required", "required is recognised")
    failures += check(possible["signing"] == "possible", "possible is recognised")
    failures += check(none["signing"] == "none", "none is recognised")
    failures += check(required["dialect"] == "2.1.0", f"dialect read: {required['dialect']}")
    return failures


def test_nonsense():
    print("Nonsense")
    failures = 0
    failures += check(bool(smbcheck.parse_answer(b"")["error"]), "empty answer yields an error")
    failures += check(bool(smbcheck.parse_answer(b"x" * 10)["error"]), "too short yields an error")
    wrong = bytearray(answer())
    wrong[4:8] = b"XXXX"
    failures += check("SMB2" in smbcheck.parse_answer(bytes(wrong))["error"],
                      "wrong marker is named")
    failures += check("status" in smbcheck.parse_answer(answer(status=0xC00000BB))["error"],
                      "an SMB status is named")
    return failures


def test_verdict():
    print("Verdict")
    failures = 0
    none_state = {"reachable": True, "signing": "none"}
    required_state = {"reachable": True, "signing": "required"}
    possible_state = {"reachable": True, "signing": "possible"}

    lines = smbcheck.findings(none_state)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "high",
                      "'none' is high - the only one that is")
    failures += check(smbcheck.findings(required_state)[0]["severity"] == "ok",
                      "'required' is ok")
    failures += check(smbcheck.findings(possible_state)[0]["severity"] == "notice",
                      "'possible' is a notice")
    failures += check(smbcheck.findings({"reachable": False}) == [],
                      "an unreachable host produces no claim")
    return failures


def main():
    print("=== SMB negotiation")
    failures = 0
    for test in (test_packet, test_three_states, test_nonsense, test_verdict):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
