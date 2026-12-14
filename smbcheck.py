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


def probe(host, port=STANDARD_PORT, timeout=4):
    """Negotiate SMB and read the signing flag. Never raises."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "security_mode": None, "signing": "unknown", "dialect": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.sendall(_negotiate_packet())
            # TCP delivers what is there right now: read the NetBIOS header
            # first, then exactly the announced length - a single recv() was
            # too short.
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
    return result


def findings(result):
    """What follows from it - worded as advice, not as a vulnerability."""
    result = result or {}
    if not result.get("reachable"):
        return []
    signing = result.get("signing")
    if signing == "required":
        return [{"check": "smb", "severity": "ok",
                 "text": "SMB requires signing - NTLM relay is ruled out by that."}]
    if signing == "possible":
        return [{"check": "smb", "severity": "notice",
                 "text": ("SMB can sign but does not require it. A device in the "
                          "network can step in between and take over logins (NTLM "
                          "relay). Since Windows 11 24H2 signing is mandatory - this "
                          "server falls behind that.")}]
    return [{"check": "smb", "severity": "high",
             "text": ("SMB cannot sign at all. Logins to this share can be "
                      "intercepted and reused in the network.")}]
