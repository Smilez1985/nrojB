"""dnscheck: what a name service reveals about itself - and what it does not.

Runs without a test framework:  python3 tests/test_dnscheck.py

The test puts up its own DNS service on UDP (like test_webcheck does with TLS)
and lets probe() run against it. What is checked is the verdict, not the
arithmetic: "answered" must not become "open", and "no answer" must not become
"validated".
"""

import os
import socket
import struct
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dnscheck  # noqa: E402

A, TXT = 1, 16


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


def _name(data, pos=12):
    parts = []
    while pos < len(data) and data[pos]:
        length = data[pos]
        parts.append(data[pos + 1:pos + 1 + length].decode('ascii', 'replace'))
        pos += 1 + length
    return '.'.join(parts), pos + 1


def _qtype(question):
    """The query type sits behind the name."""
    _qname, end = _name(question)
    return struct.unpack_from('>HH', question, end)[0]


def _answer(question, rcode=0, a=(), txt=(), ra=True, ad=False, ident=None):
    qname, end = _name(question)
    _qtype_value, _qclass = struct.unpack_from('>HH', question, end)
    asked = question[12:end + 4]

    flags = 0x8000 | (0x0080 if ra else 0) | (0x0020 if ad else 0) | (rcode & 0xF)
    answers = b''
    for address in a:
        answers += (b'\xc0\x0c' + struct.pack('>HHIH', A, 1, 60, 4)
                    + socket.inet_aton(address))
    for text in txt:
        raw = text.encode('utf-8')
        rdata = bytes([len(raw)]) + raw
        answers += (b'\xc0\x0c' + struct.pack('>HHIH', TXT, 3, 60, len(rdata)) + rdata)

    ident = struct.unpack_from('>H', question, 0)[0] if ident is None else ident
    header = struct.pack('>HHHHHH', ident, flags, 1, len(a) + len(txt), 0, 0)
    return header + asked + answers, qname, _qtype_value


class Service:
    """A DNS service on a free UDP port that answers according to `rule`."""

    def __init__(self, rule):
        self.rule = rule
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.sock.settimeout(0.2)
        while not self.done.is_set():
            try:
                data, sender = self.sock.recvfrom(4096)
            except (socket.timeout, TimeoutError, OSError):
                continue
            reply = self.rule(data)
            if reply:
                try:
                    self.sock.sendto(reply, sender)
                except OSError:
                    pass

    def stop(self):
        self.done.set()
        self.thread.join(1)
        self.sock.close()


def _rule_open_without_dnssec(question):
    """Answers everything, hands out an address for the broken names."""
    qname, _end = _name(question)
    qtype = _qtype(question)
    if qname in dnscheck.DNSSEC_BROKEN or qname == "dnssec-failed.org":
        return _answer(question, rcode=0, a=['199.43.135.53'])[0]
    if qname == "sigfail.verteiltesysteme.net":
        return _answer(question, rcode=0, a=['195.201.14.36'])[0]
    for name, kind, _label in dnscheck.REBIND_PROBES:
        if qname == name:
            return _answer(question, rcode=0, a=['10.0.0.1'])[0]
    if qtype == TXT:
        return _answer(question, rcode=0, txt=['9.11.3-1-Debian'])[0]
    return _answer(question, rcode=0, a=['93.184.216.34'])[0]


def _rule_validating(question):
    """SERVFAIL for every broken name, an answer for the control name."""
    qname, _end = _name(question)
    if qname in dnscheck.DNSSEC_BROKEN:
        return _answer(question, rcode=2)[0]
    return _answer(question, rcode=0, a=['93.184.216.34'])[0]


def _rule_rebind(**open_ranges):
    """A resolver that hands out the named ranges and filters the rest."""
    def rule(question):
        qname, _end = _name(question)
        if qname in dnscheck.DNSSEC_BROKEN:
            return _answer(question, rcode=2)[0]
        for name, kind, _label in dnscheck.REBIND_PROBES:
            if qname == name:
                if kind in open_ranges:
                    return _answer(question, rcode=0, a=['10.0.0.1'])[0]
                return _answer(question, rcode=0)[0]
        return _answer(question, rcode=0, a=['93.184.216.34'])[0]
    return rule


def _rule_empty(question):
    """Answers, but without data - like a blocklist."""
    return _answer(question, rcode=0)[0]


def _rule_wrong_id(question):
    return _answer(question, rcode=0, a=['93.184.216.34'], ident=0x1234)[0]


def test_open_without_dnssec():
    """A resolver that looks everything up for everybody and checks nothing."""
    failures = 0
    service = Service(_rule_open_without_dnssec)
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
    failures += check(result['reachable'], "resolver answers")
    failures += check(result['recursion'] == 'open', f"recursion detected: {result['recursion']}")
    failures += check(result['dnssec'] == 'not', f"missing DNSSEC validation detected: {result['dnssec']}")
    failures += check(result['version'] == '9.11.3-1-Debian', f"version read: {result['version']}")
    lines = dnscheck.findings(result)
    failures += check(any('DNSSEC' in line['text'] for line in lines), "a finding names DNSSEC")
    failures += check(all(line['severity'] == 'notice' for line in lines),
                      "none of the lines shouts 'high'")
    return failures


def test_validating():
    """SERVFAIL on the broken names means: it validates."""
    failures = 0
    service = Service(_rule_validating)
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
    failures += check(result['dnssec'] == 'validated', f"validation detected: {result['dnssec']}")
    failures += check(any(line['severity'] == 'ok' and 'DNSSEC' in line['text']
                          for line in dnscheck.findings(result)),
                      "an 'ok' names the validation")
    return failures


def test_empty_answer_is_no_statement():
    """NOERROR without data must become neither 'open' nor 'validated'."""
    failures = 0
    service = Service(_rule_empty)
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
    failures += check(result['reachable'], "resolver answers")
    failures += check(result['recursion'] == 'unknown', f"recursion stays unknown: {result['recursion']}")
    failures += check(result['dnssec'] == 'unknown', f"DNSSEC stays unknown: {result['dnssec']}")
    return failures


def test_wrong_id_is_discarded():
    """A foreign packet is not an answer."""
    failures = 0
    service = Service(_rule_wrong_id)
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=1)
    finally:
        service.stop()
    failures += check(not result['reachable'], "an answer with a foreign id does not count")
    failures += check(all(line['severity'] != 'ok' for line in dnscheck.findings(result)),
                      "and there is no 'ok' about it")
    return failures


def test_deaf_land():
    """Nobody there: no statement, no crash."""
    failures = 0
    free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    free.bind(('127.0.0.1', 0))
    port = free.getsockname()[1]
    free.close()
    started = time.time()
    result = dnscheck.probe('127.0.0.1', port, timeout=1)
    failures += check(not result['reachable'], "no resolver detected")
    lines = dnscheck.findings(result)
    failures += check(len(lines) == 1 and 'nothing was checked' in lines[0]['text'],
                      "one line says that nothing was measured")
    failures += check(all(line['severity'] != 'ok' for line in lines),
                      "and no line claims 'ok'")
    failures += check(time.time() - started < 5, "breaks off after the timeout")
    return failures


def test_rebind_loopback_is_open():
    """Private ranges filtered, 127.0.0.1 not - that is the Pi-hole case."""
    failures = 0
    service = Service(_rule_rebind(loopback=True))
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
    failures += check(result['rebind'].get('private') == 'filtered',
                      f"10/8 is filtered: {result['rebind'].get('private')}")
    failures += check(result['rebind'].get('loopback') == 'handed_out',
                      f"127.0.0.1 is handed out: {result['rebind'].get('loopback')}")
    open_lines = [line for line in dnscheck.findings(result) if 'hands out' in line['text']]
    failures += check(bool(open_lines) and '127/8' in open_lines[0]['text'],
                      "the finding names the open range")
    failures += check(bool(open_lines) and 'Filtered' in open_lines[0]['text']
                      and '10/8' in open_lines[0]['text'],
                      "and the filtered one next to it")
    return failures


def test_rebind_filtered_is_ok():
    """All three ranges filtered: that is a statement, and a good one."""
    failures = 0
    service = Service(_rule_rebind())
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
    failures += check(all(value == 'filtered' for value in result['rebind'].values())
                      and len(result['rebind']) == 3,
                      f"all three ranges filtered: {result['rebind']}")
    failures += check(any(line['severity'] == 'ok' and 'rebind' in line['text'].lower()
                          for line in dnscheck.findings(result)),
                      "an 'ok' names the rebind protection")
    return failures


def test_contradiction_is_no_verdict():
    """One probe refused, the other answered: that is no statement."""
    failures = 0

    def rule(question):
        qname, _end = _name(question)
        if qname == dnscheck.DNSSEC_BROKEN[0]:
            return _answer(question, rcode=2)[0]
        if qname == dnscheck.DNSSEC_BROKEN[1]:
            return _answer(question, rcode=0, a=['195.201.14.36'])[0]
        for name, _kind, _label in dnscheck.REBIND_PROBES:
            if qname == name:
                return _answer(question, rcode=0)[0]
        return _answer(question, rcode=0, a=['93.184.216.34'])[0]

    gehra_aufrufe = []
    echt = dnscheck.delv_verdict

    def ersatz(host, name, **kwargs):
        gehra_aufrufe.append(name)
        return {"verdict": "bogus", "text": "signatures do not verify"}

    def einsetzen(neu):
        dnscheck.delv_verdict = neu

    service = Service(rule)
    einsetzen(ersatz)
    try:
        result = dnscheck.probe('127.0.0.1', service.port, timeout=2)
    finally:
        service.stop()
        einsetzen(echt)
    failures += check(result['dnssec'] == 'contradictory',
                      f"contradiction detected: {result['dnssec']}")
    failures += check(result.get('delv', {}).get('verdict') == 'bogus',
                      f"delv second opinion is recorded: {result.get('delv')}")
    failures += check(sorted(gehra_aufrufe) == sorted(dnscheck.DNSSEC_BROKEN),
                      "delv is asked about both broken names")
    lines = dnscheck.findings(result)
    failures += check(any('contradict' in line['text'] for line in lines),
                      "the finding says it in words")
    failures += check(any('delv' in line['text'] and 'does not validate' in line['text']
                          for line in lines),
                      "and carries delv's verdict in plain words")
    failures += check(not any(line['severity'] == 'ok' and 'DNSSEC' in line['text']
                              for line in lines),
                      "and nothing claims 'validated'")
    return failures


def test_delv_verdicts():
    """delv's verdict lives in its output, not in its return code."""
    failures = 0
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        def fake(name, ausgabe):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as datei:
                datei.write("#!/bin/sh\ncat <<'EOF'\n" + ausgabe + "\nEOF\nexit 0\n")
            os.chmod(path, 0o755)
            return path

        bogus = fake("delv-bogus", ";; broken trust chain resolving 'x'\n; fully validated")
        failures += check(dnscheck.delv_verdict("192.0.2.1", "dnssec-failed.org",
                                                binary=bogus)["verdict"] == "bogus",
                          "broken trust chain beats a later 'fully validated' line")
        servfail = fake("delv-servfail", ";; resolution failed: failure")
        failures += check(dnscheck.delv_verdict("192.0.2.1", "dnssec-failed.org",
                                                binary=servfail)["verdict"] == "servfail",
                          "SERVFAIL from the resolver is read as servfail")
        good = fake("delv-good", "; fully validated\nexample.com. 300 IN A 192.0.2.1")
        failures += check(dnscheck.delv_verdict("192.0.2.1", "example.com",
                                                binary=good)["verdict"] == "validated",
                          "a valid chain is read as validated")
        nonsense = fake("delv-nichts", "irgendwas")
        failures += check(dnscheck.delv_verdict("192.0.2.1", "example.com",
                                                binary=nonsense)["verdict"] == "unknown",
                          "unreadable output stays unknown")
        failures += check(dnscheck.delv_verdict("192.0.2.1", "example.com",
                                                binary="")["verdict"] == "missing",
                          "a missing tool is named, not skipped")

    ohne = dnscheck.findings({"reachable": True, "dnssec": "contradictory",
                              "delv": {"verdict": "missing"}})
    failures += check(any("not installed" in line["text"] for line in ohne),
                      "the finding says when delv is missing")
    return failures


def main():
    print("=== DNS probe")
    failures = 0
    for test in (test_open_without_dnssec, test_validating,
                 test_empty_answer_is_no_statement, test_wrong_id_is_discarded,
                 test_deaf_land, test_rebind_loopback_is_open,
                 test_rebind_filtered_is_ok, test_contradiction_is_no_verdict,
                 test_delv_verdicts):
        print(f"--- {test.__name__}")
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
