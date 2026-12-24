"""SMB Multichannel: eine Gastsitzung, ein IOCTL, die Interface-Liste.

Laeuft ohne Testrahmen: python3 tests/test_smbchannel.py

Der Weg dorthin ist Protokoll in Bytes: NTLMSSP in SPNEGO, Tree Connect auf
IPC$, FSCTL_QUERY_NETWORK_INTERFACE_INFO. Geprueft wird, was dabei schiefgehen
kann: ein verschobenes Feld, ein falsches Blob, eine Liste, die nicht
zurueckkommt - und dass ein Server, der die Abfrage ablehnt, als "nicht
angeboten" gelesen wird und nicht als "nichts gefunden".
"""

import hashlib
import hmac
import os
import socket
import struct
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import smbchannel  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def smb2_answer(command, message_id, status, body=b"", session_id=0, tree_id=0):
    """Build an SMB2 answer the way a server would send it."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<I", header, 8, status)
    struct.pack_into("<H", header, 12, command)
    struct.pack_into("<Q", header, 24, message_id)
    struct.pack_into("<I", header, 36, tree_id)
    struct.pack_into("<Q", header, 40, session_id)
    payload = bytes(header) + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def negotiate_answer(dialect=0x0311):
    body = bytearray(64)
    struct.pack_into("<H", body, 0, 65)
    struct.pack_into("<H", body, 2, 0x03)
    struct.pack_into("<H", body, 4, dialect)
    return smb2_answer(0, 0, 0, bytes(body))


def challenge_message(challenge=b"\x01" * 8, target_info=b"\x00\x00\x00\x00"):
    flags = (smbchannel.NEGOTIATE_UNICODE | smbchannel.NEGOTIATE_NTLM
             | smbchannel.NEGOTIATE_EXTENDED_SESSIONSECURITY
             | smbchannel.NEGOTIATE_128 | smbchannel.NEGOTIATE_56
             | smbchannel.NEGOTIATE_TARGET_INFO)
    message = bytearray(48)
    message[0:8] = b"NTLMSSP\x00"
    struct.pack_into("<I", message, 8, 2)
    struct.pack_into("<I", message, 20, flags)
    message[24:32] = challenge
    struct.pack_into("<HHI", message, 40, len(target_info), len(target_info), 48)
    return bytes(message) + target_info


def session_setup_more(challenge=None, session_id=0x42):
    token = smbchannel.spnego_response(challenge if challenge is not None
                                       else challenge_message())
    body = struct.pack("<HHHH", 9, 0, 72, len(token)) + token
    return smb2_answer(1, 1, smbchannel.STATUS_MORE_PROCESSING_REQUIRED, body,
                       session_id=session_id)


def session_setup_ok(session_id=0x42, flags=smbchannel.SESSION_FLAG_IS_GUEST):
    body = struct.pack("<HHHH", 9, flags, 72, 0)
    return smb2_answer(1, 2, 0, body, session_id=session_id)


def tree_connect_ok(tree_id=0x7):
    body = bytearray(16)
    struct.pack_into("<H", body, 0, 16)
    return smb2_answer(3, 3, 0, bytes(body), session_id=0x42, tree_id=tree_id)


def ioctl_answer(interface_data, status=0, ctl_code=None):
    body = bytearray(48)
    struct.pack_into("<H", body, 0, 49)
    struct.pack_into("<I", body, 4,
                     smbchannel.IOCTL_QUERY_NETWORK_INTERFACE_INFO
                     if ctl_code is None else ctl_code)
    body[8:24] = b"\xff" * 16
    struct.pack_into("<II", body, 32, 64 + 48, len(interface_data))
    payload = bytes(body) + interface_data
    return smb2_answer(0x000B, 4, status, payload, session_id=0x42, tree_id=0x7)


def interface_entry(next_offset, if_index, address_bytes, family=2):
    """One SMB2_NETWORK_INTERFACE_INFO: header 24 bytes, SOCKADDR 128 bytes."""
    sockaddr = bytearray(128)
    struct.pack_into("<H", sockaddr, 0, family)
    if family == 2:
        sockaddr[4:8] = address_bytes
    else:
        sockaddr[8:24] = address_bytes
    return struct.pack("<IIIIQ", next_offset, if_index, 0, 0, 10_000_000_000) \
        + bytes(sockaddr)


def read_message(connection):
    raw = b""
    while len(raw) < 4:
        piece = connection.recv(4 - len(raw))
        if not piece:
            return b""
        raw += piece
    expected = int.from_bytes(raw[1:4], "big") + 4
    while len(raw) < expected:
        piece = connection.recv(min(65536, expected - len(raw)))
        if not piece:
            break
        raw += piece
    return raw


def test_ntlm_messages():
    print("NTLMSSP: NEGOTIATE, CHALLENGE lesen, AUTHENTICATE")
    failures = 0
    negotiate = smbchannel.ntlm_negotiate()
    failures += check(negotiate[0:8] == b"NTLMSSP\x00"
                      and struct.unpack_from("<I", negotiate, 8)[0] == 1,
                      "type 1 with the NTLMSSP signature")
    failures += check(b"nrojb" in negotiate, "the workstation name is in the packet")

    parsed = smbchannel.parse_challenge(challenge_message(b"\x05" * 8))
    failures += check(parsed is not None and parsed["challenge"] == b"\x05" * 8,
                      "the server challenge is read")
    failures += check(parsed["target_info"] == b"\x00\x00\x00\x00",
                      "the target info is passed on verbatim")
    failures += check(smbchannel.parse_challenge(b"NTLMSSP\x00" + b"\x00" * 40) is None,
                      "a cut-off challenge is refused")

    auth = smbchannel.ntlm_authenticate(parsed, now=1_700_000_000)
    flags = struct.unpack_from("<I", auth, 60)[0]
    failures += check(auth[0:8] == b"NTLMSSP\x00"
                      and struct.unpack_from("<I", auth, 8)[0] == 3,
                      "type 3 with the signature")
    failures += check(flags & smbchannel.NEGOTIATE_UNICODE
                      and flags & smbchannel.NEGOTIATE_EXTENDED_SESSIONSECURITY
                      and not flags & smbchannel.NEGOTIATE_KEY_EXCH,
                      "flags ask for unicode and NTLMv2, no key exchange")
    lm_len, _lm_max, lm_off = struct.unpack_from("<HHI", auth, 12)
    nt_len, _nt_max, nt_off = struct.unpack_from("<HHI", auth, 20)
    user_len, _user_max, user_off = struct.unpack_from("<HHI", auth, 36)
    failures += check(lm_len == 24 and nt_len == 16 + 28 + 4 + 4,
                      f"LM 24 bytes, NT proof plus blob (was {lm_len}/{nt_len})")
    failures += check(auth[user_off:user_off + user_len] == "nrojb".encode("utf-16-le"),
                      "the user name is there in UTF-16")
    proof = auth[nt_off:nt_off + 16]
    blob = auth[nt_off + 16:nt_off + nt_len]
    expected = hmac.new(smbchannel.NT_HASH_EMPTY_PASSWORD, b"\x05" * 8 + blob,
                        hashlib.md5).digest()
    failures += check(proof == expected,
                      "the NTLMv2 proof is HMAC-MD5 over challenge and blob")
    failures += check(blob[0:2] == b"\x01\x01" and blob[8:16] == struct.pack("<Q", 1_700_000_000 * 10_000_000 + 11644473600 * 10_000_000),
                      "the blob starts with 01 01 and carries the timestamp")
    return failures


def test_spnego_wrapping():
    print("SPNEGO: NTLMSSP steckt in einer GSS-API-Huelle")
    failures = 0
    inner = b"NTLMSSP\x00" + b"\x01" * 20
    token = smbchannel.spnego_initial(inner)
    failures += check(token[0] == 0x60, "GSS-API wrapper starts with 0x60")
    failures += check(bytes.fromhex("2b0601050502") in token[:14], "SPNEGO OID is in it")
    failures += check(bytes.fromhex("2b06010401823702020a") in token, "NTLMSSP OID is in it")
    failures += check(inner in token, "the NTLMSSP message is carried verbatim")
    response = smbchannel.spnego_response(inner)
    failures += check(response[0] == 0xA1 and inner in response,
                      "the second token is a NegTokenResp with the message")
    failures += check(smbchannel._find_ntlmssp(b"junk" + inner + b"tail") == inner + b"tail",
                      "the NTLMSSP message is found by its signature")
    return failures


def test_request_layout():
    print("Anfrage-Layout")
    failures = 0
    setup = smbchannel._session_setup_request(b"TOKEN", 1)
    failures += check(struct.unpack_from("<H", setup, 0)[0] == 25,
                      "session setup: StructureSize 25")
    offset, length = struct.unpack_from("<HH", setup, 12)
    failures += check(offset == 64 + 24 and length == 5 and setup[-5:] == b"TOKEN",
                      "security buffer after the 24 fixed bytes")
    tree = smbchannel._tree_connect_request("\\\\host\\IPC$", 1)
    path_offset, path_length = struct.unpack_from("<HH", tree, 4)
    failures += check(path_offset == 64 + 8
                      and tree[8:8 + path_length].decode("utf-16-le") == "\\\\host\\IPC$",
                      "tree connect carries the path in UTF-16")
    ioctl = smbchannel._ioctl_request(1)
    failures += check(struct.unpack_from("<I", ioctl, 4)[0]
                      == smbchannel.IOCTL_QUERY_NETWORK_INTERFACE_INFO,
                      "ioctl: control code 0x001401FC")
    failures += check(ioctl[8:24] == b"\xff" * 16, "ioctl: no file id (all 0xFF)")
    failures += check(struct.unpack_from("<I", ioctl, 48)[0] == 1,
                      "ioctl: FSCTL flag set")
    return failures


def test_interface_list():
    print("Interface-Liste lesen")
    failures = 0
    first = interface_entry(152, 3, socket.inet_aton("192.0.2.5"))
    second = interface_entry(0, 4, socket.inet_pton(socket.AF_INET6,
                                                    "2001:db8::1"), family=23)
    interfaces = smbchannel.parse_interfaces(first + second)
    failures += check(len(interfaces) == 2, f"two entries (was {len(interfaces)})")
    failures += check(interfaces[0]["address"] == "192.0.2.5"
                      and interfaces[0]["if_index"] == 3,
                      "IPv4 address and index of the first")
    failures += check(interfaces[1]["address"] == "2001:db8::1",
                      "IPv6 address of the second")
    failures += check(smbchannel.parse_interfaces(b"") == [], "empty list is empty")
    failures += check(len(smbchannel.parse_interfaces(interface_entry(0, 1,
                        socket.inet_aton("192.0.2.9")))) == 1,
                      "the last entry has Next 0")
    return failures


def test_query_against_stand_in():
    print("Abfrage gegen einen Stellvertreter-Server")
    failures = 0
    entries = (interface_entry(152, 1, socket.inet_aton("192.0.2.20"))
               + interface_entry(0, 2, socket.inet_aton("192.0.2.21")))
    script = [negotiate_answer(), session_setup_more(), session_setup_ok(),
              tree_connect_ok(), ioctl_answer(entries)]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    seen = []

    def serve():
        connection, _addr = server.accept()
        with connection:
            for reply in script:
                message = read_message(connection)
                if not message:
                    break
                seen.append(struct.unpack_from("<H", message, 4 + 12)[0])
                connection.sendall(reply)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = smbchannel.query("127.0.0.1", port, timeout=3)
    server.close()
    failures += check(seen == [0, 1, 1, 3, 0x000B],
                      f"negotiate, two session setups, tree connect, ioctl (was {seen})")
    failures += check(result["session"] == "guest" and result["error"] == "",
                      f"guest session accepted (was: {result})")
    failures += check([i["address"] for i in result["interfaces"]]
                      == ["192.0.2.20", "192.0.2.21"],
                      f"both interfaces come out: {result['interfaces']}")
    return failures


def test_refused_cases():
    print("Abgelehnte Faelle")
    failures = 0

    def run(script):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            connection, _addr = server.accept()
            with connection:
                for reply in script:
                    if not read_message(connection):
                        break
                    connection.sendall(reply)

        threading.Thread(target=serve, daemon=True).start()
        answer = smbchannel.query("127.0.0.1", port, timeout=3)
        server.close()
        return answer

    refused = run([negotiate_answer(), session_setup_more(), session_setup_ok(),
                   tree_connect_ok(),
                   ioctl_answer(b"", status=smbchannel.STATUS_INVALID_DEVICE_REQUEST)])
    failures += check(refused["interfaces"] is None
                      and "STATUS_INVALID_DEVICE_REQUEST" in refused["error"],
                      f"a refused interface query is named: {refused['error']}")
    refused_again = run([negotiate_answer(), session_setup_more(), session_setup_ok(),
                         tree_connect_ok(),
                         ioctl_answer(b"", status=smbchannel.STATUS_NOT_SUPPORTED)])
    failures += check("STATUS_NOT_SUPPORTED" in refused_again["error"],
                      "STATUS_NOT_SUPPORTED is named too")
    logon = run([negotiate_answer(), session_setup_more(),
                 smb2_answer(1, 2, smbchannel.STATUS_LOGON_FAILURE,
                             struct.pack("<HHHH", 9, 0, 72, 0), session_id=0x42)])
    failures += check(logon["session"] is None
                      and "STATUS_LOGON_FAILURE" in logon["error"],
                      f"a refused guest logon stays a refusal (was: {logon})")
    old = run([negotiate_answer(dialect=0x0302)])
    failures += check(old["interfaces"] is None and "3.0.2" in old["error"],
                      "a dialect below 3.1.1 is named, no session started")
    return failures


def main():
    print("=== SMB Multichannel")
    failures = 0
    for test in (test_ntlm_messages, test_spnego_wrapping, test_request_layout,
                 test_interface_list, test_query_against_stand_in,
                 test_refused_cases):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
