"""SMB negotiation: what is read from the answer - and what follows from it.

Runs without a test framework: python3 tests/test_smbcheck.py

The network part needs a real SMB server; what is checked here is the parsing of
fixed and self-built answers. Three things matter: the three states are told
apart (required / possible / none), and nonsense never passes as "no signing".
"""

import os
import socket
import struct
import sys
import threading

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


def smb1_answer(dialect_index=0, status=0, word_count=17):
    """Build an SMB1-NEGOTIATE answer the way a server would send it."""
    header = bytearray(32)
    header[0:4] = b"\xffSMB"
    header[4] = 0x72
    struct.pack_into("<I", header, 5, status)
    params = bytearray(max(1, word_count) * 2)
    struct.pack_into("<H", params, 0, dialect_index)
    body = bytes([word_count]) + bytes(params) + struct.pack("<H", 0)
    payload = bytes(header) + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def test_packet():
    print("Request packet")
    packet = smbcheck._negotiate_packet()
    failures = 0
    failures += check(packet[4:8] == b"\xfeSMB", "SMB2 marker in the packet")
    failures += check(packet[4 + 12:4 + 14] == b"\x00\x00", "Command is NEGOTIATE")
    length = int.from_bytes(packet[1:4], "big")
    failures += check(len(packet) == length + 4, "NetBIOS length matches the payload")

    smb1 = smbcheck._negotiate_packet_smb1()
    failures += check(smb1[4:8] == b"\xffSMB", "SMB1 marker in the second packet")
    failures += check(smb1[4 + 4] == 0x72, "SMB1 command is NEGOTIATE")
    failures += check(b"NT LM 0.12" in smb1, "the SMB1 packet offers NT LM 0.12")
    length = int.from_bytes(smb1[1:4], "big")
    failures += check(len(smb1) == length + 4, "SMB1 NetBIOS length matches the payload")
    return failures


def test_smb1_answer():
    print("SMB1 acceptance")
    failures = 0
    accepted = smbcheck.parse_smb1_answer(smb1_answer(dialect_index=0))
    failures += check(accepted["accepted"] is True, "accepted dialect is read as accepted")
    failures += check(accepted["dialect_index"] == 0, "dialect index 0 is named")
    refused = smbcheck.parse_smb1_answer(smb1_answer(dialect_index=0xFFFF, word_count=1))
    failures += check(refused["accepted"] is False, "0xFFFF means no dialect accepted")
    error = smbcheck.parse_smb1_answer(smb1_answer(status=0xC00000BB))
    failures += check(error["accepted"] is False and "status" in error["error"],
                      "an SMB1 error status is not acceptance")
    smb2 = smbcheck.parse_smb1_answer(answer())
    failures += check(smb2["accepted"] is False and "SMB2" in smb2["error"],
                      "an SMB2 answer is not SMB1 acceptance")
    short = smbcheck.parse_smb1_answer(b"\x00\x00\x00\x05abc")
    failures += check(short["accepted"] is None and short["error"],
                      "a cut-off answer says so instead of claiming")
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


def test_probe_against_a_local_server():
    """probe() asks both questions on the wire and keeps them apart."""
    print("Probe against a stand-in server")
    failures = 0
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]

    def serve():
        for _ in range(2):
            verbindung, _addr = server.accept()
            with verbindung:
                kopf = verbindung.recv(4)
                laenge = int.from_bytes(kopf[1:4], "big")
                payload = verbindung.recv(laenge)
                if payload[0:4] == b"\xffSMB":
                    verbindung.sendall(smb1_answer(dialect_index=0))
                else:
                    verbindung.sendall(answer(security_mode=0x03))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = smbcheck.probe("127.0.0.1", port, timeout=2)
    server.close()
    failures += check(result["reachable"] and result["signing"] == "required",
                      "the SMB2 answer is still what it was")
    failures += check(result["smb1"] is True, "the SMB1 answer is read as accepted")
    return failures


def test_retry_after_an_empty_answer():
    """A server that closes without a byte gets one more try."""
    print("Empty answer from the SMB1 probe")
    failures = 0
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]

    def serve():
        first, _addr = server.accept()
        with first:
            first.recv(1024)
        second, _addr = server.accept()
        with second:
            second.recv(1024)
            second.sendall(smb1_answer(dialect_index=0))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = smbcheck.probe_smb1("127.0.0.1", port, timeout=2)
    server.close()
    failures += check(result["smb1"] is True, f"second attempt is read: {result}")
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

    with_smb1 = smbcheck.findings({"reachable": True, "signing": "required", "smb1": True})
    failures += check(len(with_smb1) == 2 and with_smb1[1]["severity"] == "notice"
                      and "SMBv1" in with_smb1[1]["text"],
                      "SMB1 accepted becomes its own notice line")
    no_smb1 = smbcheck.findings({"reachable": True, "signing": "required", "smb1": False})
    failures += check(len(no_smb1) == 2 and no_smb1[1]["severity"] == "ok",
                      "SMB1 refused is recorded as ok")
    unmeasured = smbcheck.findings({"reachable": True, "signing": "required", "smb1": None})
    failures += check(len(unmeasured) == 2 and unmeasured[1]["severity"] == "notice",
                      "an unanswered SMB1 probe is a notice, not ok")
    failures += check(len(smbcheck.findings(required_state)) == 1,
                      "a result without an smb1 field stays one line")
    return failures


def main():
    print("=== SMB negotiation")
    failures = 0
    for test in (test_packet, test_three_states, test_nonsense, test_smb1_answer,
                 test_probe_against_a_local_server, test_retry_after_an_empty_answer,
                 test_verdict):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
