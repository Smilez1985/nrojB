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


# Two answers captured 24.12.2026 from Samba 4.20.6 (Alpine, smb.conf:
# "server signing = default", "server smb encrypt = required", "server multi
# channel support = yes"): the first after a request with the encryption
# capability, the second after one without it. Samba offers AES-128-GMAC as
# its only signing algorithm.
SAMBA_311_WITH_ENCRYPTION = bytes.fromhex(
    "0000011cfe534d42400001000000000000000100010000000000000000000000"
    "00000000fffe0000000000000000000000000000000000000000000000000000"
    "0000000041000100110303006c6f63616c686f73740000000000000007000000"
    "000080000000800000008000ac70ea26e193dd01000000000000000080004a00"
    "d0000000604806062b0601050502a03e303ca00e300c060a2b06010401823702"
    "020aa32a3028a0261b246e6f745f646566696e65645f696e5f52464334313738"
    "40706c656173655f69676e6f7265000000000000010026000000000001002000"
    "010044c31e0cb1734a1c9a53cb5e293658dcfd6406cb5dddf64afbad2f4d91e4"
    "caa0000002000400000000000100020000000000080004000000000001000100"
)
SAMBA_311_WITHOUT_ENCRYPTION = bytes.fromhex(
    "0000010cfe534d42400001000000000000000100010000000000000000000000"
    "00000000fffe0000000000000000000000000000000000000000000000000000"
    "0000000041000100110302006c6f63616c686f73740000000000000007000000"
    "000080000000800000008000f4d43827e193dd01000000000000000080004a00"
    "d0000000604806062b0601050502a03e303ca00e300c060a2b06010401823702"
    "020aa32a3028a0261b246e6f745f646566696e65645f696e5f52464334313738"
    "40706c656173655f69676e6f7265000000000000010026000000000001002000"
    "01004073f920c9d06abecb74d5f1c37cb0cb5cbb2097c80620781ff421245f4c"
    "987c0000080004000000000001000100"
)



def signing_answer(algorithms=(0x0000, 0x0001), ciphers=(0x0001, 0x0002),
                   dialect=0x0311, status=0, preauth=True):
    """Build a 3.1.1 negotiate answer with the contexts a server would send."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<H", header, 12, 0)
    struct.pack_into("<I", header, 8, status)
    body = bytearray(64)
    struct.pack_into("<H", body, 0, 65)
    struct.pack_into("<H", body, 2, 0x03)
    struct.pack_into("<H", body, 4, dialect)
    contexts, count = b"", 0
    if preauth:
        data = struct.pack("<HHH", 1, 32, 0x0001) + bytes(32)
        contexts += smbcheck._negotiate_context(smbcheck.CONTEXT_PREAUTH, data)
        count += 1
    if ciphers is not None:
        data = struct.pack("<H", len(ciphers)) + b"".join(
            struct.pack("<H", c) for c in ciphers)
        contexts += smbcheck._negotiate_context(smbcheck.CONTEXT_ENCRYPTION, data)
        count += 1
    if algorithms is not None:
        data = struct.pack("<H", len(algorithms)) + b"".join(
            struct.pack("<H", a) for a in algorithms)
        contexts += smbcheck._negotiate_context(smbcheck.CONTEXT_SIGNING, data)
        count += 1
    if count:
        struct.pack_into("<H", body, 6, count)
        struct.pack_into("<I", body, 60, 64 + 64)
    payload = bytes(header) + bytes(body) + contexts
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def test_packet_with_contexts():
    print("3.1.1 request packet")
    failures = 0
    packet = smbcheck._negotiate_packet_with_contexts()
    length = int.from_bytes(packet[1:4], "big")
    failures += check(len(packet) == length + 4, "NetBIOS length matches the payload")
    payload = packet[4:]
    failures += check(payload[0:4] == b"\xfeSMB", "SMB2 marker")
    body = payload[64:]
    count = struct.unpack_from("<H", body, 2)[0]
    dialects = [struct.unpack_from("<H", body, 36 + i * 2)[0] for i in range(count)]
    failures += check(0x0311 in dialects, "the packet offers 3.1.1")
    failures += check(struct.unpack_from("<I", body, 8)[0]
                      & smbcheck.SMB2_GLOBAL_CAP_ENCRYPTION,
                      "the request says it speaks encryption")
    offset = struct.unpack_from("<I", body, 28)[0]
    contexts = struct.unpack_from("<H", body, 32)[0]
    failures += check(offset % 8 == 0 and contexts == 3,
                      "context list on an 8-byte boundary, three contexts")
    seen, position = {}, offset
    for _ in range(contexts):
        ctype, dlen = struct.unpack_from("<HH", payload, position)
        seen[ctype] = payload[position + 8:position + 8 + dlen]
        position += 8 + dlen
        if position % 8:
            position += 8 - position % 8
    failures += check(sorted(seen) == [0x0001, 0x0002, 0x0008],
                      "preauth, encryption and signing context are all there")
    preauth = seen.get(0x0001, b"")
    failures += check(preauth[0:6] == struct.pack("<HHH", 1, 32, 0x0001)
                      and len(preauth) == 38,
                      "preauth: one hash algorithm (SHA-512), 32-byte salt")
    signing = seen.get(0x0008, b"")
    failures += check(signing == struct.pack("<HHH", 2, 0x0000, 0x0001),
                      "signing: AES-128-CMAC and AES-128-GMAC are asked for")
    return failures


def test_samba_signing_answers():
    print("Samba 4.20.6 answers (captured on the wire)")
    failures = 0
    with_enc = smbcheck.parse_signing_answer(SAMBA_311_WITH_ENCRYPTION)
    failures += check(with_enc["error"] == "" and with_enc["dialect"] == "3.1.1",
                      f"3.1.1 is read (was: {with_enc})")
    failures += check(with_enc["signing_algorithms"] == ["AES-128-GMAC"],
                      f"signing algorithms: {with_enc['signing_algorithms']}")
    failures += check(with_enc["encryption_ciphers"] == ["AES-128-GCM"],
                      f"encryption ciphers: {with_enc['encryption_ciphers']}")
    without_enc = smbcheck.parse_signing_answer(SAMBA_311_WITHOUT_ENCRYPTION)
    failures += check(without_enc["dialect"] == "3.1.1"
                      and without_enc["signing_algorithms"] == ["AES-128-GMAC"],
                      "second answer: same signing list")
    failures += check(without_enc["encryption_ciphers"] is None,
                      "no encryption context -> None, not an empty offer")
    return failures


def test_signing_answer_cases():
    print("Signing answer: the cases a 3.1.1 server can send")
    failures = 0
    both = smbcheck.parse_signing_answer(signing_answer(algorithms=(0x0000, 0x0001)))
    failures += check(both["signing_algorithms"] == ["AES-128-CMAC", "AES-128-GMAC"]
                      and both["encryption_ciphers"] == ["AES-128-CCM", "AES-128-GCM"],
                      f"two algorithms and two ciphers (was: {both})")
    nothing = smbcheck.parse_signing_answer(signing_answer(algorithms=None, ciphers=None))
    failures += check(nothing["error"] == "" and nothing["dialect"] == "3.1.1"
                      and nothing["signing_algorithms"] is None
                      and nothing["encryption_ciphers"] is None,
                      "3.1.1 without contexts: dialect read, lists not announced")
    unknown = smbcheck.parse_signing_answer(signing_answer(algorithms=(0x0000, 0x0009)))
    failures += check(unknown["signing_algorithms"] == ["AES-128-CMAC", "0x0009"],
                      "an unknown algorithm keeps its number")
    old = smbcheck.parse_signing_answer(signing_answer(dialect=0x0302, preauth=False))
    failures += check(old["dialect"] == "3.0.2" and old["signing_algorithms"] is None,
                      "3.0.2 has no contexts")
    refused = smbcheck.parse_signing_answer(signing_answer(status=0xC00000BB))
    failures += check("status" in refused["error"], "an SMB status is named")
    cut = signing_answer()
    cut = cut[:len(cut) - 4]
    failures += check(bool(smbcheck.parse_signing_answer(cut)["error"]),
                      "a cut-off context is an error, not an empty offer")
    wrong = bytearray(signing_answer())
    wrong[4:8] = b"XXXX"
    failures += check("SMB2" in smbcheck.parse_signing_answer(bytes(wrong))["error"],
                      "wrong marker is named")
    return failures


def test_probe_signing_against_a_local_server():
    print("Signing probe against a stand-in server")
    failures = 0
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        verbindung, _addr = server.accept()
        with verbindung:
            kopf = verbindung.recv(4)
            laenge = int.from_bytes(kopf[1:4], "big")
            verbindung.recv(laenge)
            verbindung.sendall(SAMBA_311_WITH_ENCRYPTION)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = smbcheck.probe_signing_capabilities("127.0.0.1", port, timeout=2)
    server.close()
    failures += check(result["reachable"] and result["dialect"] == "3.1.1"
                      and result["signing_algorithms"] == ["AES-128-GMAC"],
                      f"the answer arrives as a result (was: {result})")
    return failures


def test_signing_verdict():
    print("Verdict on signing algorithms")
    failures = 0
    check_name = "smb-signing-algorithms"
    only_gmac = {"reachable": True, "dialect": "3.1.1",
                 "signing_algorithms": ["AES-128-GMAC"], "encryption_ciphers": None}
    lines = smbcheck.findings_signing_capabilities(only_gmac)
    failures += check(len(lines) == 1 and lines[0]["check"] == check_name
                      and lines[0]["severity"] == "notice"
                      and "CVE-2026-126983" in lines[0]["text"]
                      and "no SMB encryption" in lines[0]["text"],
                      f"only GMAC without encryption is a notice (was: {lines})")
    with_enc = dict(only_gmac, encryption_ciphers=["AES-128-GCM"])
    lines = smbcheck.findings_signing_capabilities(with_enc)
    failures += check(lines[0]["severity"] == "notice"
                      and "AES-128-GCM" in lines[0]["text"]
                      and "no SMB encryption" not in lines[0]["text"],
                      "only GMAC with encryption offered names the cipher")
    both = {"reachable": True, "dialect": "3.1.1",
            "signing_algorithms": ["AES-128-CMAC", "AES-128-GMAC"],
            "encryption_ciphers": ["AES-128-GCM"]}
    lines = smbcheck.findings_signing_capabilities(both)
    failures += check(lines[0]["severity"] == "ok" and "AES-128-CMAC" in lines[0]["text"],
                      "CMAC next to GMAC is ok")
    silent = {"reachable": True, "dialect": "3.1.1", "signing_algorithms": None,
              "encryption_ciphers": None}
    lines = smbcheck.findings_signing_capabilities(silent)
    failures += check(lines[0]["severity"] == "ok"
                      and "AES-128-CMAC" in lines[0]["text"],
                      "3.1.1 without the context: CMAC by default, ok")
    old = {"reachable": True, "dialect": "3.0.2", "signing_algorithms": None,
           "encryption_ciphers": None}
    lines = smbcheck.findings_signing_capabilities(old)
    failures += check(lines[0]["severity"] == "ok" and "3.0.2" in lines[0]["text"],
                      "a dialect below 3.1.1 cannot have the flaw")
    empty = {"reachable": True, "dialect": "3.1.1", "signing_algorithms": [],
             "encryption_ciphers": None}
    lines = smbcheck.findings_signing_capabilities(empty)
    failures += check(lines[0]["severity"] == "notice",
                      "an empty algorithm list is not ok")
    lines = smbcheck.findings_signing_capabilities({"reachable": False,
                                                    "error": "timeout"})
    failures += check(lines[0]["severity"] == "notice" and "timeout" in lines[0]["text"],
                      "unreachable is a notice naming the reason")
    return failures


def test_multichannel_verdict():
    print("Multichannel sentence in the verdict")
    failures = 0
    only_gmac = {"reachable": True, "dialect": "3.1.1",
                 "signing_algorithms": ["AES-128-GMAC"], "encryption_ciphers": None}
    failures += check(smbcheck.needs_multichannel(only_gmac),
                      "only GMAC asks the Multichannel question")
    both = dict(only_gmac, signing_algorithms=["AES-128-CMAC", "AES-128-GMAC"])
    failures += check(not smbcheck.needs_multichannel(both),
                      "CMAC alongside: no Multichannel session")
    failures += check(not smbcheck.needs_multichannel(
        {"reachable": False, "dialect": "3.1.1", "signing_algorithms": ["AES-128-GMAC"]}),
        "unreachable host: no session")
    text = smbcheck.findings_signing_capabilities(only_gmac)[0]["text"]
    failures += check("not measured" in text, "without the query the text says so")

    two = {"reachable": True, "session": "guest", "error": "",
           "interfaces": [{"address": "192.0.2.10"}, {"address": "192.0.2.11"}]}
    text = smbcheck.findings_signing_capabilities(only_gmac, two)[0]["text"]
    failures += check("2 interfaces" in text and "192.0.2.10" in text
                      and "condition for the flaw is met" in text,
                      f"two interfaces: the condition is named (was: {text[-160:]})")
    one = dict(two, interfaces=[{"address": "192.0.2.10"}])
    text = smbcheck.findings_signing_capabilities(only_gmac, one)[0]["text"]
    failures += check("one interface" in text and "not ruled out" in text,
                      "one interface: the condition is not ruled out")
    empty = dict(two, interfaces=[])
    text = smbcheck.findings_signing_capabilities(only_gmac, empty)[0]["text"]
    failures += check("not determined" in text, "an empty interface list is not a no")
    refused = {"reachable": True, "session": "guest", "interfaces": None,
               "error": "interface query: STATUS_INVALID_DEVICE_REQUEST"}
    text = smbcheck.findings_signing_capabilities(only_gmac, refused)[0]["text"]
    failures += check("STATUS_INVALID_DEVICE_REQUEST" in text
                      and "not offered" in text,
                      "a refused query is read as Multichannel not offered")
    logon = {"reachable": True, "session": None, "interfaces": None,
             "error": "session setup: STATUS_LOGON_FAILURE"}
    text = smbcheck.findings_signing_capabilities(only_gmac, logon)[0]["text"]
    failures += check("could not be measured" in text
                      and "STATUS_LOGON_FAILURE" in text,
                      "a refused guest logon stays 'not measured' with the reason")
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
                 test_verdict, test_packet_with_contexts, test_samba_signing_answers,
                 test_signing_answer_cases, test_probe_signing_against_a_local_server,
                 test_signing_verdict, test_multichannel_verdict):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
