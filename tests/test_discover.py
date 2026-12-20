"""Discovery beyond nmap: SSDP and mDNS answers become findings.

Runs without a test framework: python3 tests/test_discover.py

The two probes talk to a stand-in UDP socket on 127.0.0.1; the parsing of an
mDNS packet is checked on a self-built answer with PTR, SRV and A records.
"""

import os
import socket
import struct
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import checker  # noqa: E402
import discover  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def _dns_answer(questions, records):
    """Build a DNS answer: records = [(name, type, rdata_bytes)]."""
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    body = b""
    for name, rtype, rdata in records:
        body += discover._name_wire(name) + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata
    return header + body


def _ptr(target):
    return discover._name_wire(target)


def _srv(port, target):
    return struct.pack(">HHH", 0, 0, port) + discover._name_wire(target)


def _a(ip):
    return socket.inet_aton(ip)


def test_parse_ssdp():
    failures = 0
    headers = discover.parse_ssdp(
        b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:NAS:1\r\n"
        b"USN: uuid:abc\r\nSERVER: Linux/5 UPnP/1.1\r\nLOCATION: http://192.0.2.5:5000/x\r\n\r\n")
    failures += check(headers.get("st") == "urn:schemas-upnp-org:device:NAS:1", "ST is read")
    failures += check(headers.get("server") == "Linux/5 UPnP/1.1", "SERVER is read")
    return failures


def test_ssdp_probe():
    print("SSDP against a local stand-in")
    failures = 0
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(2)
    port = server.getsockname()[1]

    def answer():
        try:
            _data, sender = server.recvfrom(4096)
            server.sendto(b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:NAS:1\r\n"
                          b"SERVER: Linux/5 UPnP/1.1\r\n\r\n", sender)
        except Exception:
            pass

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    devices = discover.ssdp_probe(timeout=0.8, address=("127.0.0.1", port))
    server.close()
    failures += check(len(devices) == 1 and devices[0]["ip"] == "127.0.0.1",
                      f"one device from the answer: {devices}")
    failures += check(bool(devices) and "device:NAS:1" in devices[0]["types"][0],
                      "the device type is kept")
    return failures


def test_parse_mdns():
    print("mDNS answer parsing")
    failures = 0
    packet = _dns_answer([], [
        ("_smb._tcp.local", 12, _ptr("ExampleNAS._smb._tcp.local")),
        ("ExampleNAS._smb._tcp.local", 33, _srv(445, "ExampleNAS.local")),
        ("ExampleNAS.local", 1, _a("192.0.2.5")),
    ])
    records = discover.parse_mdns(packet)
    kinds = {(name, rtype): value for name, rtype, value in records}
    failures += check(kinds.get(("_smb._tcp.local", 12)) == "ExampleNAS._smb._tcp.local",
                      "PTR value is a name")
    failures += check(kinds.get(("ExampleNAS._smb._tcp.local", 33)) == ("ExampleNAS.local", 445),
                      "SRV carries target and port")
    failures += check(kinds.get(("ExampleNAS.local", 1)) == "192.0.2.5", "A becomes an IPv4 string")
    return failures


def test_mdns_probe():
    print("mDNS against a local stand-in")
    failures = 0
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(2)
    port = server.getsockname()[1]

    def answer():
        try:
            _data, sender = server.recvfrom(4096)
            server.sendto(_dns_answer([], [
                ("_smb._tcp.local", 12, _ptr("ExampleNAS._smb._tcp.local")),
                ("ExampleNAS._smb._tcp.local", 33, _srv(445, "ExampleNAS.local")),
                ("ExampleNAS.local", 1, _a("192.0.2.5")),
            ]), sender)
        except Exception:
            pass

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    services = discover.mdns_probe(types=("_smb._tcp.local",), timeout=0.8,
                                   address=("127.0.0.1", port))
    server.close()
    failures += check(len(services) == 1, f"one service row: {services}")
    service = services[0] if services else {}
    failures += check(service.get("service") == "_smb._tcp.local"
                      and service.get("instances") == ["ExampleNAS._smb._tcp.local"],
                      "service and instance are named")
    failures += check(service.get("port") == 445 and service.get("ip") == "192.0.2.5",
                      "port and address come from SRV and A")
    return failures


def test_findings_and_wiring():
    print("Findings rows and checker wiring")
    failures = 0
    result = {
        "ssdp": [{"ip": "192.0.2.1", "types": ["upnp:rootdevice",
                                               "urn:schemas-upnp-org:device:InternetGatewayDevice:1"],
                  "server": "FRITZ!Box UPnP/1.0"}],
        "mdns": [{"ip": "192.0.2.5", "service": "_smb._tcp.local",
                  "instances": ["ExampleNAS._smb._tcp.local"], "port": 445}],
        "error": "",
    }
    rows = discover.findings(result)
    ssdp = [r for r in rows if r["check"] == "ssdp"]
    mdns = [r for r in rows if r["check"] == "mdns"]
    failures += check(len(ssdp) == 1 and ssdp[0]["severity"] == "notice"
                      and "InternetGatewayDevice" in ssdp[0]["text"],
                      "SSDP row names the device type")
    failures += check(len(mdns) == 1 and mdns[0]["target"] == "192.0.2.5:445"
                      and "ExampleNAS" in mdns[0]["text"],
                      "mDNS row names the instance and the port")

    def einsetzen(neu):
        checker.discover.measure = neu

    alt = checker.discover.measure

    def attrappe(timeout=3.0):
        return result

    einsetzen(attrappe)
    try:
        ergebnis = checker.sammle([], timeout=1, discover_scan=True)
    finally:
        einsetzen(alt)
    checks = [b["check"] for b in ergebnis["befunde"]]
    failures += check("ssdp" in checks and "mdns" in checks,
                      f"checker.sammle puts the discovery rows in the result: {checks}")
    failures += check(ergebnis["zaehlung"].get("notice") == 2,
                      "and counts them as notice")
    return failures


def main():
    print("=== Discovery beyond nmap")
    failures = 0
    for test in (test_parse_ssdp, test_ssdp_probe, test_parse_mdns, test_mdns_probe,
                 test_findings_and_wiring):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
