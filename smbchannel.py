"""smbchannel.py - ask an SMB 3.1.1 server which Multichannel interfaces it offers.

SMB Multichannel is the second half of CVE-2026-126983: the AES-128-GMAC
signing nonce is only reused when Multichannel binds another connection to a
session. Whether a server has Multichannel switched on does not show in the
negotiate answer - the capability bit is an offer (Samba leaves it out with a
single interface, measured 24.12.2026). What does show it is the interface
list the server sends for FSCTL_QUERY_NETWORK_INTERFACE_INFO.

That request needs a session and a tree connect, so this module does the
smallest one that works, with the tools we already write ourselves:

    1. NEGOTIATE (3.1.1) - the same packet smbcheck sends for the contexts
    2. SESSION_SETUP with an NTLMSSP guest logon (a user name, an empty
       password - the server maps it to its guest account, exactly what
       `smbclient -N` does in smbguest)
    3. TREE_CONNECT to IPC$
    4. one IOCTL, read the interface list, close

Nothing is listed, opened or written. The guest session is the same explicit
exception the design names for smbguest (owner's allowance, 19.12.2026, and
25.12.2026 for this interface query); it is only started when the signing
check found AES-128-GMAC as the only signing algorithm - the one case where
the question matters.

The module does not sign. A server that requires signing (Windows 11 24H2 and
later, Samba with `server signing = mandatory`) is named as "session refused"
with the reason - it is not retried with invented cryptography.
"""

import hashlib
import hmac
import os
import socket
import struct
import time

import smbcheck

STANDARD_PORT = 445

IOCTL_QUERY_NETWORK_INTERFACE_INFO = 0x001401FC
SMB2_0_IOCTL_IS_FSCTL = 0x00000001

STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_INVALID_DEVICE_REQUEST = 0xC0000010
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_FS_DRIVER_REQUIRED = 0xC000019C
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_LOGON_FAILURE = 0xC000006D

STATUS_NAMES = {
    STATUS_MORE_PROCESSING_REQUIRED: "STATUS_MORE_PROCESSING_REQUIRED",
    STATUS_INVALID_DEVICE_REQUEST: "STATUS_INVALID_DEVICE_REQUEST",
    STATUS_NOT_SUPPORTED: "STATUS_NOT_SUPPORTED",
    STATUS_FS_DRIVER_REQUIRED: "STATUS_FS_DRIVER_REQUIRED",
    STATUS_ACCESS_DENIED: "STATUS_ACCESS_DENIED",
    STATUS_LOGON_FAILURE: "STATUS_LOGON_FAILURE",
}

# NTLMSSP flags used here (MS-NLMP 2.2.2.5).
NEGOTIATE_UNICODE = 0x00000001
NEGOTIATE_OEM = 0x00000002
NEGOTIATE_REQUEST_TARGET = 0x00000004
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_ALWAYS_SIGN = 0x00008000
NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NEGOTIATE_TARGET_INFO = 0x00800000
NEGOTIATE_VERSION = 0x02000000
NEGOTIATE_128 = 0x20000000
NEGOTIATE_56 = 0x80000000
NEGOTIATE_KEY_EXCH = 0x40000000
NEGOTIATE_SIGN = 0x00000010
NEGOTIATE_SEAL = 0x00000020
NEGOTIATE_LM_KEY = 0x00000080
NEGOTIATE_DATAGRAM = 0x00000040

# The NT hash of the empty password: MD4 over nothing. A guest logon has no
# password, and NTLMv2 still asks for a response over the challenge.
NT_HASH_EMPTY_PASSWORD = bytes.fromhex("31d6cfe0d16ae931b73c59d7e0c089c0")

SESSION_FLAG_IS_GUEST = 0x0002
SESSION_FLAG_IS_NULL = 0x0004

# From MS-SMB2 2.2.32.5: SOCKADDR_STORAGE is 128 bytes; family 2 = IPv4,
# 23 = IPv6 (Windows numbering).
SOCKADDR_LENGTH = 128


def status_text(status):
    """A number we know by name, anything else as hex."""
    return STATUS_NAMES.get(status, f"0x{status:08x}")


def _der(tag, content):
    """One DER element: tag, length, content (up to 16 MB)."""
    content = bytes(content)
    size = len(content)
    if size < 0x80:
        length = bytes([size])
    elif size < 0x100:
        length = bytes([0x81, size])
    elif size < 0x10000:
        length = bytes([0x82, size >> 8, size & 0xFF])
    else:
        length = bytes([0x83, size >> 16, (size >> 8) & 0xFF, size & 0xFF])
    return bytes([tag]) + length + content


def spnego_initial(ntlm_token):
    """GSS-API NegTokenInit carrying one mechanism: NTLMSSP."""
    oid_spnego = bytes.fromhex("06062b0601050502")
    oid_ntlmssp = bytes.fromhex("060a2b06010401823702020a")
    mech_types = _der(0xA0, _der(0x30, oid_ntlmssp))
    mech_token = _der(0xA2, _der(0x04, ntlm_token))
    inner = _der(0x30, mech_types + mech_token)
    return _der(0x60, oid_spnego + _der(0xA0, inner))


def spnego_response(ntlm_token):
    """NegTokenResp carrying the NTLMSSP authenticate message."""
    return _der(0xA1, _der(0x30, _der(0xA2, _der(0x04, ntlm_token))))


def ntlm_negotiate(workstation="nrojb"):
    """NTLMSSP NEGOTIATE (type 1) for a guest logon with a user name."""
    name = workstation.encode("ascii")[:15]
    flags = (NEGOTIATE_UNICODE | NEGOTIATE_REQUEST_TARGET | NEGOTIATE_NTLM
             | NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_128
             | NEGOTIATE_56)
    # Domain fields and workstation fields, each length, max length, offset.
    domain = struct.pack("<HHI", 0, 0, 32)
    machine = struct.pack("<HHI", len(name), len(name), 32)
    return b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", flags) \
        + domain + machine + name


def _find_ntlmssp(blob):
    """The NTLMSSP message inside a SPNEGO blob - found by its signature.

    Parsing SPNEGO properly would mean an ASN.1 tree; the only NTLMSSP message
    in a session-setup answer is unambiguous, and its signature is 8 bytes of
    magic that cannot appear by accident inside DER.
    """
    index = (blob or b"").find(b"NTLMSSP\x00")
    if index < 0:
        return b""
    return blob[index:]


def parse_challenge(ntlm_message):
    """The NTLMSSP CHALLENGE (type 2): flags, server challenge, target info."""
    message = _find_ntlmssp(ntlm_message)
    if len(message) < 48 or struct.unpack_from("<I", message, 8)[0] != 2:
        return None
    flags = struct.unpack_from("<I", message, 20)[0]
    challenge = message[24:32]
    target_len, _target_max, target_offset = struct.unpack_from("<HHI", message, 40)
    target = message[target_offset:target_offset + target_len] if target_len else b""
    return {"flags": flags, "challenge": challenge, "target_info": target}


def _filetime(now=None):
    """Windows FILETIME: 100 ns steps since 1601-01-01."""
    seconds = (now if now is not None else time.time()) + 11644473600
    return int(seconds * 10000000)


def ntlm_authenticate(challenge, user="nrojb", domain="", now=None):
    """NTLMSSP AUTHENTICATE (type 3) for a user name and an empty password."""
    flags = challenge["flags"]
    flags &= ~(NEGOTIATE_KEY_EXCH | NEGOTIATE_SIGN | NEGOTIATE_SEAL
               | NEGOTIATE_LM_KEY | NEGOTIATE_DATAGRAM | NEGOTIATE_VERSION)
    flags |= NEGOTIATE_UNICODE | NEGOTIATE_NTLM | NEGOTIATE_EXTENDED_SESSIONSECURITY
    flags &= ~NEGOTIATE_OEM
    client_challenge = os.urandom(8)
    # MS-NLMP 2.2.2.7: RespType, HiRespType, Reserved1 (2), Reserved2 (4),
    # TimeStamp (8), ChallengeFromClient (8), Reserved3 (4), AvPairs.
    blob = (b"\x01\x01" + b"\x00\x00" + b"\x00\x00\x00\x00"
            + struct.pack("<Q", _filetime(now)) + client_challenge
            + b"\x00\x00\x00\x00" + challenge["target_info"]
            + b"\x00\x00\x00\x00")
    proof = hmac.new(NT_HASH_EMPTY_PASSWORD,
                     challenge["challenge"] + blob, hashlib.md5).digest()
    nt_response = proof + blob
    lm_response = hmac.new(NT_HASH_EMPTY_PASSWORD,
                           challenge["challenge"] + client_challenge,
                           hashlib.md5).digest() + client_challenge
    user_bytes = user.encode("utf-16-le")
    domain_bytes = domain.encode("utf-16-le")

    head = bytearray(64)
    head[0:8] = b"NTLMSSP\x00"
    struct.pack_into("<I", head, 8, 3)
    struct.pack_into("<I", head, 60, flags)
    parts, offset = [], 64

    def put(index, data):
        nonlocal offset
        struct.pack_into("<HHI", head, index, len(data), len(data), offset)
        parts.append(data)
        offset += len(data)

    put(12, lm_response)       # LmChallengeResponse
    put(20, nt_response)       # NtChallengeResponse
    put(28, domain_bytes)      # DomainName
    put(36, user_bytes)        # UserName
    put(44, b"")               # Workstation
    put(52, b"")               # EncryptedRandomSessionKey
    return bytes(head) + b"".join(parts)


def _smb2_header(command, message_id, session_id=0, tree_id=0, flags=0):
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)
    struct.pack_into("<H", header, 6, 1)          # CreditCharge
    struct.pack_into("<H", header, 12, command)
    struct.pack_into("<H", header, 14, 1)         # CreditRequest
    struct.pack_into("<I", header, 16, flags)
    struct.pack_into("<Q", header, 24, message_id)
    struct.pack_into("<I", header, 32, 0xFEFF)
    struct.pack_into("<I", header, 36, tree_id)
    struct.pack_into("<Q", header, 40, session_id)
    return bytes(header)


def _read_message(connection):
    """Read one NetBIOS-framed message: header first, then its exact length."""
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


def _send(connection, message, message_id, session_id=0, tree_id=0, flags=0,
          command=0):
    payload = _smb2_header(command, message_id, session_id, tree_id, flags) + message
    connection.sendall(b"\x00" + len(payload).to_bytes(3, "big") + payload)


def _answer(raw):
    """Status, header fields and body of an SMB2 answer. None when unreadable."""
    if not raw or len(raw) < 4 + 64:
        return None
    length = int.from_bytes(raw[1:4], "big")
    if length + 4 > len(raw):
        return None
    payload = raw[4:]
    if payload[0:4] != b"\xfeSMB":
        return None
    return {"status": struct.unpack_from("<I", payload, 8)[0],
            "command": struct.unpack_from("<H", payload, 12)[0],
            "message_id": struct.unpack_from("<Q", payload, 24)[0],
            "tree_id": struct.unpack_from("<I", payload, 36)[0],
            "session_id": struct.unpack_from("<Q", payload, 40)[0],
            "payload": payload}


def _session_setup_request(token, message_id):
    # MS-SMB2 2.2.5: StructureSize, Flags, SecurityMode, Capabilities,
    # Channel, SecurityBufferOffset, SecurityBufferLength, PreviousSessionId.
    body = bytearray(24)
    struct.pack_into("<H", body, 0, 25)            # StructureSize
    body[2] = 0                                    # Flags
    body[3] = 0x00                                 # SecurityMode: no signing
    struct.pack_into("<I", body, 4, 0)             # Capabilities
    struct.pack_into("<I", body, 8, 0)             # Channel
    struct.pack_into("<H", body, 12, 64 + 24)      # SecurityBufferOffset
    struct.pack_into("<H", body, 14, len(token))   # SecurityBufferLength
    struct.pack_into("<Q", body, 16, 0)            # PreviousSessionId
    return bytes(body) + token


def _tree_connect_request(path, message_id):
    encoded = path.encode("utf-16-le")
    body = bytearray(8)
    struct.pack_into("<H", body, 0, 9)             # StructureSize
    struct.pack_into("<H", body, 4, 64 + 8)        # PathOffset
    struct.pack_into("<H", body, 6, len(encoded))  # PathLength
    return bytes(body) + encoded


def _ioctl_request(message_id):
    body = bytearray(56)
    struct.pack_into("<H", body, 0, 57)            # StructureSize
    struct.pack_into("<I", body, 4, IOCTL_QUERY_NETWORK_INTERFACE_INFO)
    body[8:24] = b"\xff" * 16                      # FileId: no file
    struct.pack_into("<I", body, 24, 64 + 56)      # InputOffset
    struct.pack_into("<I", body, 28, 0)            # InputCount
    struct.pack_into("<I", body, 32, 0)            # MaxInputResponse
    struct.pack_into("<I", body, 36, 64 + 56)      # OutputOffset
    struct.pack_into("<I", body, 40, 0)            # OutputCount
    struct.pack_into("<I", body, 44, 65536)        # MaxOutputResponse
    struct.pack_into("<I", body, 48, SMB2_0_IOCTL_IS_FSCTL)
    return bytes(body)


def _sockaddr_text(storage):
    """Read the address out of a SOCKADDR_STORAGE block."""
    if len(storage) < 4:
        return ""
    family = struct.unpack_from("<H", storage, 0)[0]
    if family == 2 and len(storage) >= 8:          # AF_INET
        return socket.inet_ntop(socket.AF_INET, storage[4:8])
    if family == 23 and len(storage) >= 24:        # AF_INET6 (Windows)
        return socket.inet_ntop(socket.AF_INET6, storage[8:24])
    if family == 10 and len(storage) >= 24:        # AF_INET6 (Linux numbering)
        return socket.inet_ntop(socket.AF_INET6, storage[8:24])
    return ""


def parse_interfaces(data):
    """Walk SMB2_NETWORK_INTERFACE_INFO entries (MS-SMB2 2.2.32.5).

    Each entry says how far the next one is ("Next"); 0 marks the last. The
    length is not fixed - IPv4 and IPv6 entries differ - so the offsets decide.
    """
    interfaces = []
    position = 0
    seen = set()
    while position + 24 <= len(data) and position not in seen:
        seen.add(position)
        following, if_index, capability, _reserved = struct.unpack_from(
            "<IIII", data, position)
        link_speed = struct.unpack_from("<Q", data, position + 16)[0]
        sockaddr = data[position + 24:position + 24 + SOCKADDR_LENGTH]
        interfaces.append({"if_index": if_index, "capability": capability,
                           "link_speed": link_speed,
                           "address": _sockaddr_text(sockaddr)})
        if following == 0:
            break
        position += following
    return interfaces


def query(host, port=STANDARD_PORT, timeout=4):
    """Ask for the Multichannel interface list. Never raises.

    Returns {"reachable", "session", "interfaces", "error"} where `session` is
    "guest" after an accepted guest logon and `interfaces` is None when the
    server did not answer the query.
    """
    result = {"host": host, "port": port, "reachable": False, "session": None,
              "interfaces": None, "error": ""}
    try:
        connection = socket.create_connection((host, port), timeout=timeout)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    except Exception as error:            # noqa: BLE001 - never crash
        result["error"] = str(error)[:80]
        return result
    try:
        with connection:
            return _query_within(connection, result, host)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
        return result
    except Exception as error:            # noqa: BLE001 - never crash
        result["error"] = str(error)[:80]
        return result


def _query_within(connection, result, host):
    message_id = 0
    # 1. NEGOTIATE (3.1.1 with the contexts)
    connection.sendall(smbcheck._negotiate_packet_with_contexts())
    read = _answer(_read_message(connection))
    if read is None:
        result["error"] = "negotiate answer unreadable"
        return result
    if read["status"] != 0:
        result["error"] = "negotiate: " + status_text(read["status"])
        return result
    dialect = smbcheck.parse_signing_answer(
        _reframe(read)).get("dialect")
    if dialect != "3.1.1":
        result["error"] = f"dialect {dialect}, no session attempted"
        return result
    result["reachable"] = True
    message_id += 1

    # 2. SESSION_SETUP: guest logon in NTLMSSP
    token = spnego_initial(ntlm_negotiate())
    _send(connection, _session_setup_request(token, message_id), message_id,
          command=1)
    read = _answer(_read_message(connection))
    if read is None:
        result["error"] = "session setup answer unreadable"
        return result
    if read["status"] != STATUS_MORE_PROCESSING_REQUIRED:
        result["error"] = "session setup 1: " + status_text(read["status"])
        return result
    session_id = read["session_id"]
    challenge = parse_challenge(read["payload"][64:])
    if challenge is None:
        result["error"] = "no NTLMSSP challenge in the session setup answer"
        return result
    message_id += 1
    token = spnego_response(ntlm_authenticate(challenge))
    _send(connection, _session_setup_request(token, message_id), message_id,
          session_id=session_id, command=1)
    read = _answer(_read_message(connection))
    if read is None:
        result["error"] = "second session setup answer unreadable"
        return result
    if read["status"] != 0:
        result["error"] = "session setup: " + status_text(read["status"])
        return result
    body = read["payload"][64:]
    if len(body) >= 4:
        session_flags = struct.unpack_from("<H", body, 2)[0]
        if session_flags & SESSION_FLAG_IS_GUEST:
            result["session"] = "guest"
        elif session_flags & SESSION_FLAG_IS_NULL:
            result["session"] = "anonymous"
        else:
            result["session"] = "authenticated"
    message_id += 1

    # 3. TREE_CONNECT to IPC$
    path = "\\\\" + host + "\\IPC$"
    _send(connection, _tree_connect_request(path, message_id), message_id,
          session_id=session_id, command=3)
    read = _answer(_read_message(connection))
    if read is None:
        result["error"] = "tree connect answer unreadable"
        return result
    if read["status"] != 0:
        result["error"] = "tree connect to IPC$: " + status_text(read["status"])
        return result
    tree_id = read["tree_id"]
    message_id += 1

    # 4. IOCTL: the interface list
    _send(connection, _ioctl_request(message_id), message_id,
          session_id=session_id, tree_id=tree_id, command=0x000B)
    read = _answer(_read_message(connection))
    if read is None:
        result["error"] = "ioctl answer unreadable"
        return result
    if read["status"] != 0:
        result["error"] = "interface query: " + status_text(read["status"])
        return result
    body = read["payload"][64:]
    if len(body) < 48:
        result["error"] = "ioctl answer body too short"
        return result
    if struct.unpack_from("<I", body, 4)[0] != IOCTL_QUERY_NETWORK_INTERFACE_INFO:
        result["error"] = "ioctl answered a different control code"
        return result
    output_offset, output_count = struct.unpack_from("<II", body, 32)
    data = read["payload"][output_offset:output_offset + output_count]
    if output_count and len(data) < output_count:
        result["error"] = "interface list is cut off"
        return result
    result["interfaces"] = parse_interfaces(data)
    return result


def _reframe(answer):
    """The raw answer again (with NetBIOS header) - parse_signing_answer reads it."""
    payload = answer["payload"]
    return b"\x00" + len(payload).to_bytes(3, "big") + payload
