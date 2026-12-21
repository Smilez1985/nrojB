"""mqttcheck.py - ask an MQTT broker whether it lets strangers in without a password.

A client sends CONNECT with a clean session and no credentials, subscribes to
exactly one `$SYS` topic (`$SYS/broker/version`) and reads one PUBLISH. No
publish, no other topic, no login. The few MQTT 3.1.1 bytes are built here, so
no extra tool is needed on the device.

Outcomes:
    connected True    the broker accepted an anonymous client (CONNACK 0)
    connected False   the broker refused it (CONNACK code 1-5, e.g. 5 not authorised)
    reachable False   no answer - timeout or network error; that is no verdict
"""

import socket
import struct

STANDARD_PORT = 1883
READ_TOPIC = "$SYS/broker/version"
CLIENT_ID = "nrojb-check"

CONNACK_NAMES = {
    1: "unacceptable protocol version",
    2: "identifier rejected",
    3: "server unavailable",
    4: "bad user name or password",
    5: "not authorised",
}


def _string(text):
    roh = text.encode("utf-8")
    return struct.pack(">H", len(roh)) + roh


def _remaining_length(length):
    out = b""
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out += bytes([byte])
        if length == 0:
            return out


def connect_packet(client_id=CLIENT_ID):
    """MQTT 3.1.1 CONNECT: clean session, no user name, no password."""
    variable = _string("MQTT") + bytes([4, 0x02]) + struct.pack(">H", 10)
    payload = _string(client_id)
    body = variable + payload
    return b"\x10" + _remaining_length(len(body)) + body


def subscribe_packet(topic=READ_TOPIC, packet_id=1):
    """SUBSCRIBE for exactly one topic at QoS 0."""
    body = struct.pack(">H", packet_id) + _string(topic) + bytes([0])
    return b"\x82" + _remaining_length(len(body)) + body


def disconnect_packet():
    return b"\xe0\x00"


def _read_exact(sock, count):
    data = b""
    while len(data) < count:
        piece = sock.recv(count - len(data))
        if not piece:
            raise ConnectionError("connection closed")
        data += piece
    return data


def read_packet(sock):
    """Read one MQTT control packet: (type, flags, body).

    Returns None when the remaining length is malformed.
    """
    first = _read_exact(sock, 1)[0]
    ptype, flags = first >> 4, first & 0x0F
    multiplier, length = 1, 0
    for _ in range(4):
        byte = _read_exact(sock, 1)[0]
        length += (byte & 0x7F) * multiplier
        if not byte & 0x80:
            break
        multiplier *= 128
    else:
        return None
    return ptype, flags, _read_exact(sock, length)


def probe(host, port=STANDARD_PORT, timeout=3):
    """Ask one broker whether anonymous clients are accepted. Never raises."""
    result = {"host": host, "port": port, "reachable": False, "connected": None,
              "code": None, "reason": "", "topic": READ_TOPIC, "value": "", "error": ""}
    try:
        connection = socket.create_connection((host, int(port)), timeout=timeout)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    with connection:
        connection.settimeout(timeout)
        try:
            connection.sendall(connect_packet())
            packet = read_packet(connection)
            if packet is None or packet[0] != 2 or len(packet[2]) < 2:
                result["error"] = "no valid CONNACK"
                return result
            result["reachable"] = True
            code = packet[2][1]
            result["code"] = code
            if code != 0:
                result["connected"] = False
                result["reason"] = CONNACK_NAMES.get(code, f"code {code}")
                return result
            result["connected"] = True
            connection.sendall(subscribe_packet())
            try:
                while True:
                    packet = read_packet(connection)
                    if packet is None:
                        break
                    if packet[0] == 3:              # PUBLISH
                        body = packet[2]
                        if len(body) >= 2:
                            tlen = struct.unpack(">H", body[:2])[0]
                            topic = body[2:2 + tlen].decode("utf-8", "replace")
                            value = body[2 + tlen:].decode("utf-8", "replace")
                            if topic == READ_TOPIC:
                                result["value"] = " ".join(value.split())[:120]
                                break
                    elif packet[0] in (9, 12, 13):   # SUBACK, PINGRESP, ...
                        continue
            except (socket.timeout, TimeoutError, ConnectionError, OSError):
                pass
            try:
                connection.sendall(disconnect_packet())
            except OSError:
                pass
        except (socket.timeout, TimeoutError):
            result["error"] = "timeout"
        except (ConnectionError, OSError) as error:
            result["error"] = str(error)[:80]
    return result


def findings(result):
    """What follows from it - worded as advice, not as a vulnerability."""
    result = result or {}
    if result.get("connected") is True:
        text = "The MQTT broker accepts anonymous clients without a login"
        if result.get("value"):
            text += f" and reports {result.get('topic')}: '{result['value']}'"
        text += (". Anyone in the network can subscribe and publish - set "
                 "`allow_anonymous false` and credentials, or restrict it to the broker host.")
        return [{"check": "mqtt", "severity": "notice", "text": text}]
    if result.get("connected") is False:
        return [{"check": "mqtt", "severity": "ok",
                 "text": ("The MQTT broker refuses anonymous clients (CONNACK "
                          f"{result.get('code')}: {result.get('reason') or 'refused'}).")}]
    return [{"check": "mqtt", "severity": "notice",
             "text": ("MQTT on port " + str(result.get("port") or STANDARD_PORT) +
                      " did not answer (" + (result.get("error") or "no answer") +
                      ") - nothing was checked.")}]
