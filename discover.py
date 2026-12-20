"""discover.py - services that never show up in a port scan.

Two multicast questions, the same a phone or a browser sends when it looks for
devices in the local network:

  * SSDP (UPnP): `M-SEARCH * HTTP/1.1` with `ssdp:all` to 239.255.255.250:1900.
  * mDNS: PTR questions for the service enumeration name and a list of common
    service types to 224.0.0.251:5353 (unicast-response bit set, so answers
    come to this socket).

Nothing is opened towards an answer: no HTTP GET on `LOCATION`, no login, no
file access. What arrives is recorded as what it claims to be - a device name
is a claim, not a verified fact.

Outcome:
    {"ssdp": [{"ip", "types": [...], "server"}],
     "mdns": [{"ip", "service", "instances": [...], "port"}],
     "error": ""}
"""

import socket
import struct
import time

SSDP_ADDRESS = ("239.255.255.250", 1900)
MDNS_ADDRESS = ("224.0.0.251", 5353)

SSDP_QUERY = ("M-SEARCH * HTTP/1.1\r\n"
              "HOST: 239.255.255.250:1900\r\n"
              "MAN: \"ssdp:discover\"\r\n"
              "MX: 2\r\n"
              "ST: ssdp:all\r\n\r\n").encode("ascii")

MDNS_TYPES = ("_services._dns-sd._udp.local", "_http._tcp.local",
              "_https._tcp.local", "_ssh._tcp.local", "_smb._tcp.local",
              "_workstation._tcp.local", "_device-info._tcp.local",
              "_hap._tcp.local", "_matter._tcp.local", "_mqtt._tcp.local",
              "_ipp._tcp.local", "_googlecast._tcp.local",
              "_esphomelib._tcp.local", "_homeassistant._tcp.local")

SERVICES_NAME = "_services._dns-sd._udp.local"

TYPE_PTR = 12
TYPE_A = 1
TYPE_SRV = 33


# -- SSDP -------------------------------------------------------------------

def parse_ssdp(data):
    """Read the key: value lines of an SSDP answer (lower-case keys)."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data or "")
    headers = {}
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers


def ssdp_probe(timeout=3.0, address=SSDP_ADDRESS):
    """Send one M-SEARCH and collect the answers, one entry per device."""
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(SSDP_QUERY, address)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, sender = sock.recvfrom(8192)
            except socket.timeout:
                continue
            headers = parse_ssdp(data)
            ip = sender[0]
            eintrag = found.setdefault(ip, {"ip": ip, "types": set(), "server": ""})
            st = headers.get("st") or headers.get("nt") or ""
            if st:
                eintrag["types"].add(st[:120])
            if headers.get("server"):
                eintrag["server"] = headers["server"][:120]
    except OSError:
        pass
    finally:
        sock.close()
    ergebnis = []
    for ip in sorted(found):
        eintrag = found[ip]
        eintrag["types"] = sorted(eintrag["types"])
        ergebnis.append(eintrag)
    return ergebnis


# -- mDNS -------------------------------------------------------------------

def _name_wire(name):
    return b"".join(bytes([len(p)]) + p.encode("utf-8")
                    for p in name.strip(".").split(".") if p) + b"\x00"


def _read_name(data, pos, tiefe=0):
    """Decode a DNS name with compression pointers. Returns (name, next_pos)."""
    if tiefe > 10:
        raise ValueError("name pointer loop")
    parts = []
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return ".".join(parts), pos + 1
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("name pointer cut off")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            sub, _end = _read_name(data, pointer, tiefe + 1)
            if sub:
                parts.append(sub)
            return ".".join(parts), pos + 2
        parts.append(data[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    raise ValueError("name without end")


def mdns_query(types=MDNS_TYPES):
    """One query packet with a PTR question per type (unicast answers)."""
    questions = b"".join(_name_wire(name) + struct.pack(">HH", TYPE_PTR, 0x8001)
                         for name in types)
    header = struct.pack(">HHHHHH", 0, 0, len(types), 0, 0, 0)
    return header + questions


def parse_mdns(data):
    """Read the answer records. Returns (records, questions_seen).

    A record is (name, type, value): PTR value is a name, A is an IPv4 string,
    SRV is (target, port). Other types are skipped.
    """
    records = []
    if not data or len(data) < 12:
        return records
    _ident, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    pos = 12
    for _ in range(qd):
        _name, pos = _read_name(data, pos)
        pos += 4
    for _ in range(an + ns + ar):
        name, pos = _read_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        rdstart = pos
        if pos + rdlength > len(data):
            break
        if rtype == TYPE_PTR:
            value, _ = _read_name(data, rdstart)
            records.append((name, rtype, value))
        elif rtype == TYPE_A and rdlength == 4:
            records.append((name, rtype, ".".join(str(b) for b in data[rdstart:rdstart + 4])))
        elif rtype == TYPE_SRV and rdlength >= 7:
            port = struct.unpack(">H", data[rdstart + 4:rdstart + 6])[0]
            target, _ = _read_name(data, rdstart + 6)
            records.append((name, rtype, (target, port)))
        pos = rdstart + rdlength
    return records


def mdns_probe(types=MDNS_TYPES, timeout=2.5, address=MDNS_ADDRESS):
    """Send one mDNS query and build the service list from the answers."""
    ptr = []
    srv = {}
    addresses = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.sendto(mdns_query(types), address)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, sender = sock.recvfrom(8192)
            except socket.timeout:
                continue
            for name, rtype, value in parse_mdns(data):
                if rtype == TYPE_PTR:
                    ptr.append((sender[0], name, value))
                elif rtype == TYPE_SRV:
                    srv[name.lower()] = value
                elif rtype == TYPE_A:
                    addresses[name.lower()] = value
    except OSError:
        pass
    finally:
        sock.close()

    grouped = {}
    for sender_ip, service, instance in ptr:
        if service.lower() == SERVICES_NAME:
            continue
        target, port = srv.get(instance.lower(), ("", None))
        ip = addresses.get(target.lower(), sender_ip)
        key = (ip, service)
        eintrag = grouped.setdefault(key, {"ip": ip, "service": service,
                                           "instances": set(), "port": port})
        eintrag["instances"].add(instance[:120])
    ergebnis = []
    for key in sorted(grouped):
        eintrag = grouped[key]
        eintrag["instances"] = sorted(eintrag["instances"])
        ergebnis.append(eintrag)
    return ergebnis


# -- one measurement, and what it means for the findings page ----------------

def measure(timeout=3.0):
    """Both questions. A failure in one does not take the other down."""
    result = {"ssdp": [], "mdns": [], "error": ""}
    try:
        result["ssdp"] = ssdp_probe(timeout=timeout)
    except Exception as error:            # noqa: BLE001 - never crash a run
        result["error"] = f"SSDP: {str(error)[:80]}"
    try:
        result["mdns"] = mdns_probe(timeout=max(1.0, timeout - 0.5))
    except Exception as error:            # noqa: BLE001
        result["error"] = (result["error"] + f" mDNS: {str(error)[:80]}").strip()
    return result


def findings(result):
    """Rows for the findings page: one per device and per announced service."""
    result = result or {}
    lines = []
    for device in result.get("ssdp") or []:
        types = [t for t in (device.get("types") or []) if t]
        device_types = [t for t in types if "device:" in t.lower()] or types[:3]
        beschreibung = ", ".join(device_types[:3]) or "UPnP"
        text = f"SSDP (UPnP) device answers: {beschreibung}"
        if device.get("server"):
            text += f" ({device['server']})"
        text += "."
        lines.append({"ip": device.get("ip") or "?", "target": device.get("ip") or "?",
                      "check": "ssdp", "severity": "notice", "text": text,
                      "measured": {"types": types[:8], "server": device.get("server", "")}})
    for service in result.get("mdns") or []:
        instances = [i for i in (service.get("instances") or []) if i]
        text = f"mDNS announces {service.get('service') or '?'}"
        if instances:
            text += ": " + ", ".join(instances[:3])
        if service.get("port"):
            text += f" on port {service['port']}"
        text += "."
        target = service.get("ip") or "?"
        if service.get("port"):
            target = f"{target}:{service['port']}"
        lines.append({"ip": service.get("ip") or "?", "target": target,
                      "check": "mdns", "severity": "notice", "text": text,
                      "measured": {"instances": instances[:6], "port": service.get("port")}})
    if result.get("error"):
        lines.append({"ip": "-", "target": "multicast", "check": "discover",
                      "severity": "notice",
                      "text": f"Discovery error: {result['error']}",
                      "measured": {}})
    return lines
