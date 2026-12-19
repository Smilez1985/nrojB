"""dnscheck.py - ask a name service whether it works for strangers.

Two questions, both without a login, both with an ordinary DNS query:

  1. **Recursion.** A resolver that answers for a name it does not host itself
     has looked it up for us. That is its job inside a home network - but only
     there. Whether it does the same for the world is not measurable from here;
     what is measured is "answers this client", not "answers everybody".
  2. **DNSSEC validation.** `dnssec-failed.org` is deliberately broken-signed.
     A resolver that validates answers SERVFAIL. Whoever hands out the address
     anyway does not validate - and then every answer in the network can be
     forged without a single packet being intercepted.

Plus the version, if the service volunteers it on `version.bind` (class CHAOS) -
a small thing, but it says what is running there.

No package, no tool: a DNS header is a dozen fields. What is NOT measured here
is written in the design - among other things rebinding per range and whether
the resolver is reachable from outside.

Second opinion from `delv`: when the two broken-signature probes contradict
each other, delv (bind9-dnsutils) asks the same resolver and validates the
signatures *itself* instead of believing the resolver's SERVFAIL or its
address. If delv is not installed the finding says so; it is never skipped
silently.
"""

import os
import shutil
import socket
import struct
import subprocess

STANDARD_PORT = 53
CONTROL_NAME = "example.com"
BROKEN_SIGNATURE = "dnssec-failed.org"

A = 1
TXT = 16
CLASS_IN = 1
CLASS_CHAOS = 3

RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
               4: "NOTIMP", 5: "REFUSED"}


def _name_packet(name):
    """Labels with a length byte, a trailing dot as the 0 terminator."""
    parts = [p for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"


def packet(name, qtype=A, qclass=CLASS_IN, ident=0):
    """A query with RD=1 ("please look this up")."""
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    return header + _name_packet(name) + struct.pack(">HH", qtype, qclass)


def _skip_name(data, pos):
    """Step over a name - including a compression pointer (0xC0)."""
    while pos < len(data):
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:      # pointer: two bytes, then on
            return pos + 2
        pos += 1 + length
    return pos


def parse(data):
    """Read header and answers without a third-party library."""
    result = {"rcode": None, "recursion_available": None, "validated": None,
              "a": [], "txt": [], "error": ""}
    if len(data) < 12:
        result["error"] = "answer shorter than a DNS header"
        return result
    _ident, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", data, 0)
    if not flags & 0x8000:
        result["error"] = "not an answer packet"
        return result
    result["rcode"] = RCODE_NAMES.get(flags & 0x000F, f"RCODE {flags & 0x000F}")
    result["recursion_available"] = bool(flags & 0x0080)
    result["validated"] = bool(flags & 0x0020)     # AD bit: validated by the resolver

    pos = 12
    for _ in range(qd):
        pos = _skip_name(data, pos) + 4
    for _ in range(an):
        if pos >= len(data):
            break
        pos = _skip_name(data, pos)
        if pos + 10 > len(data):
            break
        rtype, _klass, _ttl, length = struct.unpack_from(">HHIH", data, pos)
        pos += 10
        rdata = data[pos:pos + length]
        pos += length
        if rtype == A and length == 4:
            result["a"].append(".".join(str(b) for b in rdata))
        elif rtype == TXT and rdata:
            text = rdata[1:1 + rdata[0]].decode("utf-8", "replace")
            if text:
                result["txt"].append(text)
    return result


def query(host, name, qtype=A, timeout=4, port=STANDARD_PORT, qclass=CLASS_IN):
    """One question, one answer. Never raises."""
    result = {"name": name, "qtype": qtype, "qclass": qclass, "answered": False,
              "rcode": None, "recursion_available": None, "validated": None,
              "a": [], "txt": [], "error": ""}
    ident = struct.unpack(">H", os.urandom(2))[0]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(packet(name, qtype, qclass, ident), (host, port))
            raw, _sender = s.recvfrom(4096)
    except (socket.timeout, TimeoutError):
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    except Exception as error:          # noqa: BLE001 - never crash
        result["error"] = str(error)[:80]
        return result

    if len(raw) < 2 or struct.unpack_from(">H", raw, 0)[0] != ident:
        result["error"] = "answer id does not match"
        return result
    parsed = parse(raw)
    result.update(parsed)
    result["answered"] = parsed["error"] == ""
    return result


# Rebinding: a public name that points at a private address. The zones nip.io
# and sslip.io do exactly that - they translate the address inside the name. No
# foreign device is touched, it is an ordinary query.
#
# Three probes, because resolvers filter by RANGE, not by "private": measured on
# 2026-12-13, the FRITZ!Box blocks its own subnet plus 127.0.0.1 but hands out
# 10/8 and 172.16/12; the Pi-hole blocks every RFC 1918 net but lets 127.0.0.1
# through (dnsmasq: rebind-localhost-ok). A verdict about "rebind protection"
# without naming the ranges would be a guess.
REBIND_PROBES = (
    ("10.0.0.1.sslip.io", "private", "10/8"),
    ("127.0.0.1.nip.io", "loopback", "127/8 (loopback)"),
    ("169.254.1.1.nip.io", "linklocal", "169.254/16 (link-local)"),
)

# Two broken-signature probes, because one is not a verdict. Measured on
# 2026-12-13: the FRITZ!Box answered one of them with SERVFAIL and the other,
# minutes later, with an address. Only matching results are written down.
DNSSEC_BROKEN = ("dnssec-failed.org", "sigfail.verteiltesysteme.net")

DELV_TIMEOUT = 6

def delv_verdict(host, name, timeout=DELV_TIMEOUT, binary=None, port=STANDARD_PORT):
    """Ask delv about one name and read its verdict.

    delv validates the signature chain itself. Measured on 19.12.2026 against
    three validating resolvers: they answer SERVFAIL and delv says "resolution
    failed: failure". Against a resolver that hands out the broken record delv
    says "broken trust chain" or "no valid signature found". The tool exits 0
    in both cases - the verdict lives in the text, not in the return code.
    """
    path = binary if binary is not None else shutil.which("delv")
    if not path:
        return {"verdict": "missing", "text": "delv is not installed"}
    try:
        done = subprocess.run([path, "-p", str(port), f"@{host}", name, "A"],
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"verdict": "unknown", "text": "delv: timeout"}
    except OSError as error:
        return {"verdict": "unknown", "text": f"delv: {str(error)[:80]}"}
    output = ((done.stdout or "") + (done.stderr or ""))
    text = output.lower()
    # Order matters: a broken answer still carries a "fully validated" line for
    # the part of the chain that was fine.
    if ("broken trust chain" in text or "no valid signature" in text
            or "rrsig failed to verify" in text or "no valid rrsig" in text):
        return {"verdict": "bogus", "text": "signatures do not verify"}
    if "resolution failed: failure" in text or "servfail" in text:
        return {"verdict": "servfail", "text": "resolver answered SERVFAIL"}
    if "; fully validated" in text:
        return {"verdict": "validated", "text": "fully validated"}
    return {"verdict": "unknown", "text": "delv gave no clear verdict"}

def _delv_zweitmeinung(host, timeout, port=STANDARD_PORT):
    """Ask delv about both broken names and condense the two verdicts."""
    per_name = {}
    for name in DNSSEC_BROKEN:
        per_name[name] = delv_verdict(host, name, timeout=max(DELV_TIMEOUT, timeout * 2),
                                      port=port)
    kinds = {v["verdict"] for v in per_name.values()}
    if "missing" in kinds:
        verdict = "missing"
    elif "bogus" in kinds:
        verdict = "bogus"
    elif kinds == {"servfail"}:
        verdict = "servfail"
    elif kinds == {"validated"}:
        verdict = "validated"
    else:
        verdict = "unknown"
    return {"verdict": verdict,
            "per_name": {name: v["verdict"] for name, v in per_name.items()}}


def probe(host, port=STANDARD_PORT, timeout=4):
    """Question one resolver. Result as a dict, never an exception."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "recursion": "unknown", "dnssec": "unknown", "version": None,
              "control_name": CONTROL_NAME, "dnssec_probes": DNSSEC_BROKEN,
              "dnssec_per_probe": {}, "rebind": {}, "delv": None}

    control = query(host, CONTROL_NAME, A, timeout, port)
    if not control["answered"]:
        result["error"] = control["error"] or "no answer"
        return result
    result["reachable"] = True

    # Recursion only if an address really comes back. A resolver answering with
    # NOERROR and an empty answer (filter, blocklist) did not look anything up -
    # that is no statement.
    if control["a"]:
        result["recursion"] = "open" if control["recursion_available"] else "closed"
    elif control["rcode"] == "REFUSED":
        result["recursion"] = "closed"

    # DNSSEC: both probes must agree. If they contradict each other or an answer
    # is missing, it stays "unknown" - a claim from half a measurement is exactly
    # the mistake that already happened here.
    verdicts = {}
    for name in DNSSEC_BROKEN:
        answer = query(host, name, A, timeout, port)
        if not answer["answered"]:
            verdicts[name] = "unknown"
        elif answer["rcode"] == "SERVFAIL":
            verdicts[name] = "validated"
        elif answer["a"]:
            verdicts[name] = "not"
        else:
            verdicts[name] = "unknown"
    result["dnssec_per_probe"] = verdicts
    values = set(verdicts.values())
    if values == {"validated"}:
        result["dnssec"] = "validated"
    elif values == {"not"}:
        result["dnssec"] = "not"
    elif "validated" in values and "not" in values:
        result["dnssec"] = "contradictory"
        # Second opinion only where the two probes disagree: delv validates
        # the chain itself instead of believing the resolver.
        result["delv"] = _delv_zweitmeinung(host, timeout, port)
    # otherwise "unknown": no answer is no statement.

    version = query(host, "version.bind", TXT, timeout, port, qclass=CLASS_CHAOS)
    if version["answered"] and version["txt"]:
        result["version"] = version["txt"][0][:60]

    # Rebinding protection: does the resolver hand out a private address for a
    # public name? Three outcomes per probe - handed out, filtered (answer
    # without data) and no answer (no statement). "Filtered" only counts if the
    # resolver answers at all: a service that answers everything empty does not
    # filter, it does not work.
    for name, kind, _label in REBIND_PROBES:
        if not control["a"]:
            result["rebind"][kind] = "unknown"
            continue
        answer = query(host, name, A, timeout, port)
        if not answer["answered"]:
            result["rebind"][kind] = "unknown"
        elif answer["a"]:
            result["rebind"][kind] = "handed_out"
        else:
            result["rebind"][kind] = "filtered"
    return result


def findings(result):
    """What follows from it. An empty list means: nothing measured, nothing to say."""
    result = result or {}
    if not result.get("reachable"):
        # The scan saw port 53 open, but an ordinary DNS query stays unanswered.
        # No finding here would be a claim - so it says that nothing was measured.
        return [{"check": "dns", "severity": "notice",
                 "text": ("The scan saw port 53 open, but a DNS query over UDP stayed "
                          "unanswered - nothing was checked. Possible causes are a "
                          "service on TCP only or a filter.")}]

    lines = []
    if result.get("recursion") == "open":
        lines.append({"check": "dns", "severity": "notice",
                      "text": ("The name service looks up arbitrary names for this "
                               "client. Inside a home network that is its job; whether "
                               "it does the same from outside cannot be measured from "
                               "here - the router therefore has to block it towards "
                               "the WAN.")})
    elif result.get("recursion") == "closed":
        lines.append({"check": "dns", "severity": "ok",
                      "text": "The name service does not answer foreign names (no recursion)."})

    if result.get("dnssec") == "not":
        lines.append({"check": "dns", "severity": "notice",
                      "text": ("The name service does not validate DNSSEC signatures: "
                               "both deliberately broken probe names are answered "
                               "instead of refused. That makes every answer in the "
                               "network forgeable without intercepting a single "
                               "packet.")})
    elif result.get("dnssec") == "validated":
        lines.append({"check": "dns", "severity": "ok",
                      "text": "The name service validates DNSSEC and refuses forged answers."})
    elif result.get("dnssec") == "contradictory":
        text = ("The two DNSSEC probes contradict each other: one is "
                "refused, the other answered. No verdict can be made "
                "from that - measure twice, with a pause in between.")
        delv = result.get("delv") or {}
        verdict = delv.get("verdict")
        if verdict == "bogus":
            text += (" delv validated the answers itself: the resolver handed out "
                     "records whose signature does not verify - it does not "
                     "validate DNSSEC.")
        elif verdict == "servfail":
            text += (" delv validated them itself: the resolver answered SERVFAIL "
                     "for both broken names - this time it validated.")
        elif verdict == "missing":
            text += (" A second opinion is not possible here: delv is not "
                     "installed.")
        elif verdict:
            text += " delv gave no clear verdict of its own."
        lines.append({"check": "dns", "severity": "notice", "text": text})

    if result.get("version"):
        lines.append({"check": "dns", "severity": "notice",
                      "text": (f"The name service discloses its version "
                               f"('{result['version']}') - a hint for anyone looking "
                               f"for known holes.")})

    rebind = result.get("rebind") or {}
    handed_out = [label for _name, kind, label in REBIND_PROBES
                  if rebind.get(kind) == "handed_out"]
    filtered = [label for _name, kind, label in REBIND_PROBES
                if rebind.get(kind) == "filtered"]
    unknown = [label for _name, kind, label in REBIND_PROBES
               if rebind.get(kind) == "unknown"]
    if rebind and not handed_out and not unknown:
        lines.append({"check": "dns", "severity": "ok",
                      "text": ("The name service refuses public names that point at "
                               "private, loopback or link-local addresses (rebind "
                               "protection for all three ranges).")})
    elif handed_out:
        lines.append({"check": "dns", "severity": "notice",
                      "text": ("The name service hands out public names that point at "
                               "private addresses: " + ", ".join(handed_out) +
                               ". A foreign page can thereby make its own name point at "
                               "machines in exactly those ranges (DNS rebinding)." +
                               (" Filtered: " + ", ".join(filtered) + "." if filtered else ""))})

    if not lines:
        lines.append({"check": "dns", "severity": "notice",
                      "text": ("The name service answers, but neither recursion nor "
                               "DNSSEC could be established - nothing was checked.")})
    return lines
