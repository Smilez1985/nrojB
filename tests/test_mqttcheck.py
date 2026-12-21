"""mqttcheck: an anonymous CONNECT and one read of $SYS/broker/version.

Runs without a test framework: python3 tests/test_mqttcheck.py

A tiny stand-in MQTT broker on 127.0.0.1 checks the bytes on the wire and sends
back the three possible answers: accepted with a PUBLISH, refused with CONNACK
5, or silence.
"""

import os
import socket
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import mqttcheck  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def _publish(topic, payload):
    body = mqttcheck._string(topic) + payload.encode()
    return b"\x30" + mqttcheck._remaining_length(len(body)) + body


class Broker:
    """Plays one connection according to `code` (CONNACK code, None = silence)."""

    def __init__(self, code=0, topic=None, payload=""):
        self.code = code
        self.topic = topic
        self.payload = payload
        self.seen = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            conn, _addr = self.sock.accept()
        except OSError:
            return
        conn.settimeout(2)
        with conn:
            try:
                packet = mqttcheck.read_packet(conn)
                if packet is None:
                    return
                self.seen.append(packet[0])
                if self.code is None:
                    return
                conn.sendall(bytes([0x20, 0x02, 0x00, self.code]))
                if self.code != 0:
                    return
                packet = mqttcheck.read_packet(conn)
                if packet is None:
                    return
                self.seen.append(packet[0])
                conn.sendall(bytes([0x90, 0x03, 0x00, 0x01, 0x00]))
                if self.topic:
                    conn.sendall(_publish(self.topic, self.payload))
                try:
                    mqttcheck.read_packet(conn)   # DISCONNECT
                except Exception:
                    pass
            except Exception:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def test_packets():
    failures = 0
    connect = mqttcheck.connect_packet()
    failures += check(connect[0] == 0x10 and b"MQTT" in connect and b"\x04" in connect,
                      "CONNECT has the MQTT protocol name and level 3.1.1")
    failures += check(b"nrojb-check" in connect, "the client id is on the wire")
    subscribe = mqttcheck.subscribe_packet()
    failures += check(subscribe[0] == 0x82 and b"$SYS/broker/version" in subscribe,
                      "SUBSCRIBE asks for exactly $SYS/broker/version")
    failures += check(mqttcheck.disconnect_packet() == b"\xe0\x00", "DISCONNECT is two bytes")
    return failures


def test_accepted():
    print("Broker accepts anonymous clients")
    failures = 0
    broker = Broker(code=0, topic="$SYS/broker/version", payload="mosquitto version 2.0.18")
    try:
        result = mqttcheck.probe("127.0.0.1", broker.port, timeout=2)
    finally:
        broker.close()
    failures += check(result["reachable"] and result["connected"] is True,
                      f"anonymous CONNECT accepted: {result}")
    failures += check(result["value"] == "mosquitto version 2.0.18",
                      f"the $SYS value was read: {result['value']!r}")
    failures += check(1 in broker.seen and 8 in broker.seen, "CONNECT and SUBSCRIBE were sent")
    lines = mqttcheck.findings(result)
    failures += check(len(lines) == 1 and lines[0]["check"] == "mqtt"
                      and lines[0]["severity"] == "notice"
                      and "anonymous" in lines[0]["text"]
                      and "2.0.18" in lines[0]["text"],
                      "the finding names anonymous access and the version")
    return failures


def test_refused():
    print("Broker refuses anonymous clients")
    failures = 0
    broker = Broker(code=5)
    try:
        result = mqttcheck.probe("127.0.0.1", broker.port, timeout=2)
    finally:
        broker.close()
    failures += check(result["connected"] is False and result["code"] == 5,
                      f"CONNACK 5 is read as refusal: {result}")
    failures += check(result["reason"] == "not authorised", "the code has a name")
    lines = mqttcheck.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "ok",
                      "a refusal is recorded as ok")
    return failures


def test_silence():
    print("Silence is named, not hidden")
    failures = 0
    broker = Broker(code=None)
    try:
        result = mqttcheck.probe("127.0.0.1", broker.port, timeout=1)
    finally:
        broker.close()
    failures += check(not result["reachable"] and result["connected"] is None,
                      f"no CONNACK is no verdict: {result}")
    lines = mqttcheck.findings(result)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "nothing was checked" in lines[0]["text"],
                      "the finding says so")
    return failures


def test_wiring():
    failures = 0
    with open(os.path.join(ROOT, "checker.py"), encoding="utf-8") as datei:
        text = datei.read()
    failures += check('MQTT_PORT = "1883"' in text and "mqttcheck.probe(" in text,
                      "checker asks mqttcheck for port 1883")
    return failures


def main():
    print("=== MQTT anonymous access")
    failures = 0
    for test in (test_packets, test_accepted, test_refused, test_silence, test_wiring):
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
