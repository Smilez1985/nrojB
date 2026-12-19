"""smbcheck.py - negotiate SMB and read the signing flag. Without a login.

An SMB2-NEGOTIATE is the first thing a client sends, before any account is in
play. It says which dialects one speaks; the answer says whether the server
*can* sign and whether it *requires* it. Nothing more - no session, no login, no
share access.

Why it matters: since Windows 11 24H2 / Server 2025 signing is mandatory for
every connection. An SMB server in a home network that does not require it is no
grey area any more - and NTLM relay is the realistic attack in one's own
network, not a software exploit.

Only the `SecurityMode` field of the answer is read:
    bit 0  signing is supported
    bit 1  signing is required

A second, separate NEGOTIATE asks a different question: is SMBv1 accepted?
It offers exactly one dialect, "NT LM 0.12", in the old SMB1 packet format - an
answer names the accepted dialect or refuses. Still no login, no share, no
write: the same first packet every old client sends.

What is NOT measured here: whether an SMB1 login would succeed, whether guest
login is allowed for a share, and which shares exist. Those need a session and
belong to the tool list in the design section 9b, not to this check.
"""

import socket
import struct

STANDARD_PORT = 445
MAX_ANSWER = 64 * 1024


def _negotiate_packet():
    """An SMB2-NEGOTIATE with the dialects that are common today."""
    # 3.1.1 (0x0311) requires negotiate contexts; without them a clean server
    # answers STATUS_INVALID_PARAMETER. For the signing flag 3.0.2 is enough.
    dialects = [0x0202, 0x0210, 0x0300, 0x0302]

    # SMB2 header, field by field at the offset the specification names:
    #   0 protocol, 4 StructureSize, 6 CreditCharge, 8 Status,
    #   12 Command, 14 CreditRequest, 16 Flags, 20 NextCommand,
    #   24 MessageId (8 bytes), 32 ProcessId, 36 TreeId, 40 SessionId, 48 signature
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)       # StructureSize
    struct.pack_into("<H", header, 6, 1)        # CreditCharge
    struct.pack_into("<H", header, 12, 0)       # Command = NEGOTIATE
    struct.pack_into("<H", header, 14, 1)       # CreditRequest
    struct.pack_into("<Q", header, 24, 0)       # MessageId
    struct.pack_into("<I", header, 32, 0xFEFF)  # ProcessId

    # 36-byte base body, then the dialect list - the buffer has to hold both.
    body = bytearray(36 + len(dialects) * 2)
    struct.pack_into("<H", body, 0, 36)             # StructureSize
    struct.pack_into("<H", body, 2, len(dialects))  # DialectCount
    struct.pack_into("<H", body, 4, 0x0001)         # SecurityMode: signing enabled
    struct.pack_into("<I", body, 8, 0)              # Capabilities
    body[12:28] = bytes(16)                         # ClientGuid
    for i, dialect in enumerate(dialects):
        struct.pack_into("<H", body, 36 + i * 2, dialect)

    payload = bytes(header) + bytes(body)
    # NetBIOS session header: 1 byte type + 3 bytes length
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def parse_answer(raw):
    """Pull SecurityMode and the chosen dialect out of the answer.

    Returns: {"security_mode": int, "signing": "required"|"possible"|"none",
              "dialect": "3.1.1"|..., "error": ""}
    """
    result = {"security_mode": None, "signing": "unknown", "dialect": None,
              "error": ""}
    if not raw or len(raw) < 4 + 64 + 4:
        result["error"] = "answer too short"
        return result
    length = int.from_bytes(raw[1:4], "big")
    if length + 4 > len(raw):
        result["error"] = f"answer incomplete ({len(raw)} of {length + 4})"
        return result

    payload = raw[4:]
    if payload[0:4] != b"\xfeSMB":
        result["error"] = "not an SMB2 answer"
        return result

    status = struct.unpack_from("<I", payload, 8)[0]
    if status != 0:
        result["error"] = f"SMB status 0x{status:08x}"
        return result

    # Answer body from offset 64: StructureSize(2), SecurityMode(2), Dialect(2)
    body = payload[64:]
    if len(body) < 4:
        result["error"] = "answer body missing"
        return result
    mode = struct.unpack_from("<H", body, 2)[0]
    result["security_mode"] = mode
    if mode & 0x02:
        result["signing"] = "required"
    elif mode & 0x01:
        result["signing"] = "possible"
    else:
        result["signing"] = "none"

    if len(body) >= 6:
        dialect = struct.unpack_from("<H", body, 4)[0]
        result["dialect"] = f"{dialect >> 8}.{(dialect >> 4) & 0xF}.{dialect & 0xF}"
    return result


def _negotiate_packet_smb1():
    """An SMB1-NEGOTIATE with exactly one dialect: "NT LM 0.12"."""
    header = bytearray(32)
    header[0:4] = b"\xffSMB"
    header[4] = 0x72                        # SMB_COM_NEGOTIATE
    struct.pack_into("<I", header, 5, 0)    # Status: success
    header[9] = 0x18                        # flags: canonical paths
    struct.pack_into("<H", header, 26, 0xFEFF)  # PID
    dialect = b"\x02NT LM 0.12\x00"         # buffer format: 0x02, name, NUL
    body = bytes([0]) + struct.pack("<H", len(dialect)) + dialect
    payload = bytes(header) + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def parse_smb1_answer(raw):
    """Read an SMB1-NEGOTIATE answer: did the server accept "NT LM 0.12"?"""
    result = {"accepted": None, "dialect_index": None, "error": ""}
    if not raw or len(raw) < 4 + 32 + 3:
        result["error"] = "answer too short"
        return result
    length = int.from_bytes(raw[1:4], "big")
    if length + 4 > len(raw):
        result["error"] = f"answer incomplete ({len(raw)} of {length + 4})"
        return result
    payload = raw[4:]
    if payload[0:4] == b"\xfeSMB":
        result["accepted"] = False
        result["error"] = "server answered SMB2"
        return result
    if payload[0:4] != b"\xffSMB":
        result["error"] = "not an SMB1 answer"
        return result
    status = struct.unpack_from("<I", payload, 5)[0]
    if status != 0:
        result["accepted"] = False
        result["error"] = f"SMB1 status 0x{status:08x}"
        return result
    word_count = payload[32]
    if word_count < 1:
        result["accepted"] = False
        result["error"] = "SMB1 answer without parameters"
        return result
    dialect_index = struct.unpack_from("<H", payload, 33)[0]
    result["dialect_index"] = dialect_index
    if dialect_index == 0xFFFF:
        result["accepted"] = False
        result["error"] = "no offered dialect accepted"
        return result
    result["accepted"] = True
    return result


def _read_message(connection):
    """Read one NetBIOS-framed message: header first, then exactly its length."""
    raw = b""
    while len(raw) < 4:
        piece = connection.recv(4 - len(raw))
        if not piece:
            break
        raw += piece
    if len(raw) == 4:
        expected = int.from_bytes(raw[1:4], "big") + 4
        while len(raw) < expected:
            piece = connection.recv(min(65536, expected - len(raw)))
            if not piece:
                break
            raw += piece
    return raw


def probe_smb1(host, port=STANDARD_PORT, timeout=4):
    """Ask the server whether it accepts SMBv1. Never raises.

    One retry when the server closes the connection without a single byte:
    measured 20.12.2026 on a NAS with SMBv1 off - 3 of 6 tries ended empty,
    the others came back with a full "no offered dialect accepted" answer.
    """
    result = {"smb1": None, "error": ""}
    for attempt in range(2):
        try:
            with socket.create_connection((host, port), timeout=timeout) as connection:
                connection.sendall(_negotiate_packet_smb1())
                raw = _read_message(connection)
        except (socket.timeout, TimeoutError):
            result["error"] = "timeout"
            break
        except OSError as error:
            result["error"] = str(error)[:80]
            if attempt == 0:
                continue
            break
        except Exception as error:            # noqa: BLE001 - never crash
            result["error"] = str(error)[:80]
            break
        if not raw and attempt == 0:
            result["error"] = "empty answer"
            continue
        read = parse_smb1_answer(raw)
        if read["accepted"] is not None:
            result["smb1"] = read["accepted"]
        result["error"] = read.get("error", "")
        break
    return result


def probe(host, port=STANDARD_PORT, timeout=4):
    """Negotiate SMB and read the signing flag. Never raises."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "security_mode": None, "signing": "unknown", "dialect": None,
              "smb1": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.sendall(_negotiate_packet())
            raw = _read_message(connection)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    except Exception as error:            # noqa: BLE001 - never crash
        result["error"] = str(error)[:80]
        return result

    read = parse_answer(raw)
    result.update(read)
    result["reachable"] = not read.get("error")
    if result["reachable"]:
        result["smb1"] = probe_smb1(host, port, timeout).get("smb1")
    return result


def findings(result):
    """What follows from it - worded as advice, not as a vulnerability."""
    result = result or {}
    if not result.get("reachable"):
        return []
    signing = result.get("signing")
    if signing == "required":
        lines = [{"check": "smb", "severity": "ok",
                  "text": "SMB requires signing - NTLM relay is ruled out by that."}]
    elif signing == "possible":
        lines = [{"check": "smb", "severity": "notice",
                  "text": ("SMB can sign but does not require it. A device in the "
                           "network can step in between and take over logins (NTLM "
                           "relay). Since Windows 11 24H2 signing is mandatory - this "
                           "server falls behind that.")}]
    else:
        lines = [{"check": "smb", "severity": "high",
                  "text": ("SMB cannot sign at all. Logins to this share can be "
                           "intercepted and reused in the network.")}]
    if "smb1" in result:
        if result["smb1"] is True:
            lines.append({"check": "smb", "severity": "notice",
                          "text": ("SMBv1 (dialect NT LM 0.12) is accepted. SMBv1 "
                                   "cannot negotiate signing and is the protocol of "
                                   "WannaCry and other worms; where no device needs "
                                   "it, switch it off (Samba: "
                                   "'server min protocol = SMB2').")})
        elif result["smb1"] is False:
            lines.append({"check": "smb", "severity": "ok",
                          "text": ("SMBv1 is not accepted - the server refused the "
                                   "NT LM 0.12 dialect.")})
        else:
            lines.append({"check": "smb", "severity": "notice",
                          "text": ("SMBv1 acceptance could not be determined: the "
                                   "SMB1 negotiate stayed unanswered or unreadable.")})
    return lines
