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

A third negotiation asks a different question again: which signing algorithms
does an SMB 3.1.1 server offer? Only 3.1.1 carries negotiate contexts, and one
of them - SMB2_SIGNING_CAPABILITIES - lists AES-128-CMAC and/or AES-128-GMAC.
Since December 2026 that matters: AES-GMAC signs with a nonce derived from the
message ID, which resets when SMB Multichannel binds a second connection to a
session (CVE-2026-126983). The answer also names the encryption ciphers the
server offers, the mitigation. Whether Multichannel is switched on is not
measured; the negotiate does not say.

What is NOT measured here: whether an SMB1 login would succeed, whether guest
login is allowed for a share, and which shares exist. Those need a session and
belong to the tool list in the design section 9b, not to this check.
"""

import os
import socket
import struct

STANDARD_PORT = 445
MAX_ANSWER = 64 * 1024

# SMB 3.1.1 negotiate contexts (MS-SMB2 2.2.3.1). Contexts exist only for
# 3.1.1; a server that picks 3.0.2 or older answers without any.
DIALECT_311 = 0x0311
DIALECTS_WITH_CONTEXTS = [0x0300, 0x0302, DIALECT_311]
CONTEXT_PREAUTH = 0x0001
CONTEXT_ENCRYPTION = 0x0002
CONTEXT_SIGNING = 0x0008

# SMB2 signing algorithms (MS-SMB2 2.2.3.1.7) and encryption ciphers
# (2.2.3.1.2). Unknown numbers keep their hex value - better than dropping
# what the server said.
SIGNING_ALGORITHMS = {0x0000: "AES-128-CMAC", 0x0001: "AES-128-GMAC"}
ENCRYPTION_CIPHERS = {0x0001: "AES-128-CCM", 0x0002: "AES-128-GCM",
                      0x0003: "AES-256-CCM", 0x0004: "AES-256-GCM"}
# Without this bit in the request a server leaves the cipher list out
# (measured 24.12.2026 on Samba 4.20.6: 0x0 -> no context, 0x40 -> context).
SMB2_GLOBAL_CAP_ENCRYPTION = 0x00000040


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


def _negotiate_context(context_type, data):
    """One SMB2_NEGOTIATE_CONTEXT: type, length, 4 reserved bytes, data, padding."""
    block = struct.pack("<HH4x", context_type, len(data)) + bytes(data)
    if len(block) % 8:
        block += bytes(8 - len(block) % 8)
    return block


def _negotiate_packet_with_contexts():
    """An SMB2-NEGOTIATE that offers 3.1.1 and carries the three client contexts.

    3.1.1 without a pre-authentication context is answered with
    STATUS_INVALID_PARAMETER, so the contexts are not optional here. They are:
    pre-authentication (SHA-512 and a salt), encryption (the four AES ciphers)
    and signing (AES-128-CMAC and AES-128-GMAC) - the question we came for.
    """
    dialects = DIALECTS_WITH_CONTEXTS

    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    struct.pack_into("<H", header, 4, 64)       # StructureSize
    struct.pack_into("<H", header, 6, 1)        # CreditCharge
    struct.pack_into("<H", header, 12, 0)       # Command = NEGOTIATE
    struct.pack_into("<H", header, 14, 1)       # CreditRequest
    struct.pack_into("<Q", header, 24, 0)       # MessageId
    struct.pack_into("<I", header, 32, 0xFEFF)  # ProcessId

    body = bytearray(36 + len(dialects) * 2)
    struct.pack_into("<H", body, 0, 36)             # StructureSize
    struct.pack_into("<H", body, 2, len(dialects))  # DialectCount
    struct.pack_into("<H", body, 4, 0x0001)         # SecurityMode: signing enabled
    struct.pack_into("<I", body, 8, SMB2_GLOBAL_CAP_ENCRYPTION)
    body[12:28] = bytes(16)                         # ClientGuid
    for i, dialect in enumerate(dialects):
        struct.pack_into("<H", body, 36 + i * 2, dialect)

    # The context list starts on an 8-byte boundary and its offset counts from
    # the start of the SMB2 header (body offsets 28/32, not 28 as before).
    offset = 64 + len(body)
    if offset % 8:
        offset += 8 - offset % 8
    struct.pack_into("<I", body, 28, offset)        # NegotiateContextOffset
    struct.pack_into("<H", body, 32, 3)             # NegotiateContextCount

    preauth = struct.pack("<HHH", 1, 32, 0x0001) + os.urandom(32)
    encryption = struct.pack("<H", 4) + struct.pack("<HHHH", 0x0001, 0x0002,
                                                    0x0003, 0x0004)
    signing = struct.pack("<H", 2) + struct.pack("<HH", 0x0000, 0x0001)
    contexts = (_negotiate_context(CONTEXT_PREAUTH, preauth)
                + _negotiate_context(CONTEXT_ENCRYPTION, encryption)
                + _negotiate_context(CONTEXT_SIGNING, signing))

    payload = bytes(header) + bytes(body)
    payload += bytes(offset - len(payload)) + contexts
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _algorithm_list(data, names):
    """A counted list of 16-bit algorithm ids; None when it is cut off."""
    if len(data) < 2:
        return None
    count = struct.unpack_from("<H", data, 0)[0]
    if len(data) < 2 + count * 2:
        return None
    listed = []
    for index in range(count):
        number = struct.unpack_from("<H", data, 2 + index * 2)[0]
        listed.append(names.get(number, f"0x{number:04x}"))
    return listed


def parse_signing_answer(raw):
    """Which signing algorithms and encryption ciphers the 3.1.1 answer names.

    Returns {"dialect", "signing_algorithms", "encryption_ciphers", "error"}.
    The two lists stay None when the server sent no such context: a dialect
    below 3.1.1 has no contexts at all, and a 3.1.1 server from before the
    signing context signs with AES-128-CMAC by dialect default. None is
    "not announced", not "nothing offered".
    """
    result = {"dialect": None, "signing_algorithms": None,
              "encryption_ciphers": None, "error": ""}
    if not raw or len(raw) < 4 + 64 + 64:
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

    # Answer body from offset 64: DialectRevision at 4, NegotiateContextCount
    # at 6, NegotiateContextOffset at 60.
    body = payload[64:]
    dialect = struct.unpack_from("<H", body, 4)[0]
    result["dialect"] = f"{dialect >> 8}.{(dialect >> 4) & 0xF}.{dialect & 0xF}"
    count = struct.unpack_from("<H", body, 6)[0]
    offset = struct.unpack_from("<I", body, 60)[0]
    if dialect != DIALECT_311 or count == 0:
        return result
    if offset < 64 + 64 or offset >= len(payload):
        result["error"] = "negotiate context offset is outside the answer"
        return result

    position = offset
    for _ in range(count):
        if position + 8 > len(payload):
            result["error"] = "negotiate context list is cut off"
            return result
        context_type, data_length = struct.unpack_from("<HH", payload, position)
        data = payload[position + 8:position + 8 + data_length]
        if len(data) < data_length:
            result["error"] = "negotiate context data is cut off"
            return result
        if context_type == CONTEXT_SIGNING:
            listed = _algorithm_list(data, SIGNING_ALGORITHMS)
            if listed is None:
                result["error"] = "signing capabilities are cut off"
                return result
            result["signing_algorithms"] = listed
        elif context_type == CONTEXT_ENCRYPTION:
            listed = _algorithm_list(data, ENCRYPTION_CIPHERS)
            if listed is None:
                result["error"] = "encryption capabilities are cut off"
                return result
            result["encryption_ciphers"] = listed
        position += 8 + data_length
        if position % 8:
            position += 8 - position % 8
    return result


def probe_signing_capabilities(host, port=STANDARD_PORT, timeout=4):
    """Ask an SMB server (3.1.1) which signing algorithms it offers. Never raises."""
    result = {"reachable": False, "dialect": None, "signing_algorithms": None,
              "encryption_ciphers": None, "error": ""}
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.sendall(_negotiate_packet_with_contexts())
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

    read = parse_signing_answer(raw)
    result.update(read)
    result["reachable"] = not read.get("error")
    return result


def needs_multichannel(result):
    """True when the signing offer alone decides the CVE question."""
    result = result or {}
    return (bool(result.get("reachable")) and result.get("dialect") == "3.1.1"
            and result.get("signing_algorithms") == ["AES-128-GMAC"])


# A server that does not offer Multichannel refuses the interface query with
# one of these; anything else (a refused logon, a timeout) is "not measured".
QUERY_REFUSED = ("STATUS_NOT_SUPPORTED", "STATUS_INVALID_DEVICE_REQUEST",
                 "STATUS_FS_DRIVER_REQUIRED")


def _multichannel_sentence(multichannel):
    """One sentence from the interface query - what it proves, and what not."""
    multichannel = multichannel or {}
    error = str(multichannel.get("error") or "")
    interfaces = multichannel.get("interfaces")
    if interfaces is None:
        if any(name in error for name in QUERY_REFUSED):
            return (" SMB Multichannel: the server refuses the interface list (" + error
                    + ") - Multichannel is not offered, and without it the flaw cannot "
                      "be triggered.")
        return (" SMB Multichannel could not be measured: "
                + (error or "no reason given") + ".")
    if not interfaces:
        return (" SMB Multichannel: the server answers the interface query but names no "
                "interface - the state is not determined.")
    addresses = [str(entry.get("address") or "?") for entry in interfaces]
    if len(interfaces) == 1:
        return (" SMB Multichannel: the server announces one interface (" + addresses[0]
                + "). A second connection over the same NIC (RSS) is still possible - the "
                  "condition is not ruled out.")
    return (" SMB Multichannel: the server announces " + str(len(interfaces))
            + " interfaces (" + ", ".join(addresses) + ") - the condition for the flaw is "
              "met: a second connection can be bound to the session.")


def findings_signing_capabilities(result, multichannel=None):
    """The signing algorithms an SMB server offers - and what follows for CVE-2026-126983.

    `multichannel` is the result of smbchannel.query for the same host, or None
    when the question did not arise (any signing offer other than GMAC alone).
    """
    result = result or {}
    check = "smb-signing-algorithms"
    if not result.get("reachable"):
        return [{"check": check, "severity": "notice",
                 "text": ("The SMB signing algorithms could not be read: "
                          + (result.get("error") or "no reason given")
                          + " - nothing was checked.")}]
    dialect = result.get("dialect")
    if dialect != "3.1.1":
        return [{"check": check, "severity": "ok",
                 "text": (f"The server negotiates SMB dialect {dialect}, not 3.1.1 - "
                          "AES-128-GMAC signing (CVE-2026-126983) exists only in 3.1.1.")}]
    algorithms = result.get("signing_algorithms")
    ciphers = result.get("encryption_ciphers") or []
    if algorithms is None:
        return [{"check": check, "severity": "ok",
                 "text": ("SMB 3.1.1 without an SMB2_SIGNING_CAPABILITIES context - the "
                          "server signs with AES-128-CMAC; AES-128-GMAC (CVE-2026-126983) "
                          "is not offered.")}]
    if not algorithms:
        return [{"check": check, "severity": "notice",
                 "text": ("SMB 3.1.1 announces a signing algorithm list but names no "
                          "algorithm - the list could not be read, nothing was checked.")}]
    if algorithms == ["AES-128-GMAC"]:
        tail = (" A client that signs with AES-128-GMAC reuses the nonce when SMB "
                "Multichannel binds a second connection to a session (CVE-2026-126983) "
                "- signatures become forgeable.")
        if ciphers:
            text = ("SMB 3.1.1 offers only AES-128-GMAC for signing; SMB encryption is "
                    "offered (" + ", ".join(ciphers) + ")." + tail
                    + " Mitigation: require SMB encryption on the share, or remove "
                      "AES-128-GMAC from the signing order.")
        else:
            text = ("SMB 3.1.1 offers only AES-128-GMAC for signing and no SMB "
                    "encryption." + tail
                    + " Mitigation: switch Multichannel off or remove AES-128-GMAC from "
                      "the signing order.")
        if multichannel is None:
            text += " Whether Multichannel is on is not measured."
        else:
            text += _multichannel_sentence(multichannel)
        return [{"check": check, "severity": "notice", "text": text}]
    text = "SMB 3.1.1 offers signing algorithms " + ", ".join(algorithms)
    if ciphers:
        text += "; SMB encryption: " + ", ".join(ciphers)
    if "AES-128-GMAC" in algorithms:
        text += (" - AES-128-CMAC is offered as well, so AES-128-GMAC "
                 "(CVE-2026-126983) is one of two choices")
    text += "."
    return [{"check": check, "severity": "ok", "text": text}]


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
