"""nsecheck.py - nmap's safe scripts as a measurement, not as a verdict.

There are protocols other people have worked on for fifteen years. SSH is the
best example: nmap's `ssh2-enum-algos` reads a server's algorithm lists from the
first negotiation - without a login, without a payload. Rebuilding that
ourselves would be weeks of work for a worse result.

Two rules that follow from the design (§9b):

  * **Category `safe` only.** No `vuln`, no `brute`. What runs here is a
    negotiation, not an attack.
  * **The output is a measurement, the wording is ours.** If a script says
    "vulnerable", that is quoted, not adopted.

What does NOT happen here: nmap is called with a fixed script list, the XML is
read and translated into lines. A missing script or a missing nmap is a finding,
not silence.
"""

import shutil
import subprocess
import xml.etree.ElementTree as ET

STANDARD_PORT = 22
SCRIPTS = ("ssh2-enum-algos", "ssh-auth-methods")
HTTP_SCRIPTS = ("http-methods",)
TLS_SCRIPTS = ("ssl-enum-ciphers",)
TLS_PORTS = ("443", "8443", "9443")
WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
WEAK_CIPHER_WORDS = ("RC4", "3DES", "DES-", "NULL", "EXPORT", "MD5", "ANON")
HTTP_RISKY = ("PUT", "DELETE", "TRACE", "CONNECT")
SMB_SECURITY_SCRIPTS = ("smb2-security-mode",)
SMB_CAP_SCRIPTS = ("smb2-capabilities",)

# Algorithms considered weak today, kept short and justified: SHA-1 in KEX and
# signatures (Terrapin, SHAttered), CBC modes (padding oracles), arcfour/3des/des
# (broken or too short), MD5 MACs.
WEAK = {
    "kex_algorithms": {
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1", "rsa1024-sha1",
    },
    "server_host_key_algorithms": {"ssh-dss", "ssh-rsa"},
    "encryption_algorithms": {
        "3des-cbc", "des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour",
        "arcfour128", "arcfour256", "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "rijndael-cbc@lysator.liu.se", "none",
    },
    "mac_algorithms": {
        "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
        "umac-64@openssh.com", "none",
    },
}
KEX_STRICT = "kex-strict-s-v00@openssh.com"

READABLE = {
    "kex_algorithms": "key exchange",
    "server_host_key_algorithms": "host key",
    "encryption_algorithms": "encryption",
    "mac_algorithms": "message authentication",
}


def tool_present():
    """Is nmap there? Missing is a finding, not a silent outage."""
    return shutil.which("nmap") is not None


def command(host, port=STANDARD_PORT, scripts=SCRIPTS):
    """The command line, verifiable character by character (in tests too)."""
    return ["nmap", "-Pn", "-n", "-T3", "-p", str(port),
            "--script", ",".join(scripts),
            "--script-timeout", "20s", "--host-timeout", "60s",
            "-oX", "-", host]


def run_nmap(host, port=STANDARD_PORT, scripts=SCRIPTS, timeout=90):
    """Start nmap. Never raises."""
    result = {"ok": False, "xml": "", "error": ""}
    if not tool_present():
        result["error"] = "nmap is not installed"
        return result
    try:
        finished = subprocess.run(command(host, port, scripts), capture_output=True,
                                  text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    if finished.returncode != 0:
        result["error"] = (finished.stderr or "nmap exited with an error").strip()[:120]
        return result
    result["ok"] = True
    result["xml"] = finished.stdout
    return result


def parse(xml_text):
    """Pull the tables per script out of the XML: {script: {table: [values]}}."""
    result = {"scripts": {}, "error": ""}
    if not xml_text or "<nmaprun" not in xml_text:
        result["error"] = "no nmap output"
        return result
    try:
        tree = ET.fromstring(xml_text)
    except ET.ParseError as error:
        result["error"] = f"XML unreadable: {error}"[:100]
        return result

    # Depending on the script, results hang off the port or off the host.
    for node in tree.iter():
        if node.tag != "script":
            continue
        name = node.get("id") or ""
        tables = {}
        for table in node.findall("table"):
            key = table.get("key") or ""
            tables[key] = [(element.text or "").strip()
                           for element in table.findall("elem")]
        result["scripts"][name] = tables
    return result


def _script_node(xml_text, script_id):
    """The <script id=...> node of an nmap XML, or None."""
    try:
        tree = ET.fromstring(xml_text or "")
    except ET.ParseError:
        return None
    for node in tree.iter():
        if node.tag == "script" and node.get("id") == script_id:
            return node
    return None


def parse_tls(xml_text):
    """Read protocols -> [{name, strength}] and the least strength from the XML."""
    result = {"protocols": {}, "least": "", "error": ""}
    node = _script_node(xml_text, "ssl-enum-ciphers")
    if node is None:
        result["error"] = "script ssl-enum-ciphers delivered nothing"
        return result
    for table in node.findall("table"):
        protocol = (table.get("key") or "").strip()
        if not protocol:
            continue
        ciphers = []
        for sub in table.findall("table"):
            if (sub.get("key") or "") != "ciphers":
                continue
            for entry in sub.findall("table"):
                values = {}
                for elem in entry.findall("elem"):
                    values[(elem.get("key") or "").strip()] = (elem.text or "").strip()
                if values.get("name"):
                    ciphers.append({"name": values["name"],
                                    "strength": values.get("strength", "")})
        result["protocols"][protocol] = ciphers
    for elem in node.findall("elem"):
        if (elem.get("key") or "").strip() == "least strength":
            result["least"] = (elem.text or "").strip()
    if not result["protocols"]:
        result["error"] = "ssl-enum-ciphers answered without a protocol list"
    return result


def probe_tls(host, port=443, timeout=45):
    """Ask a TLS port which protocols and ciphers it offers (safe script)."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "protocols": {}, "least": "", "tool": tool_present()}
    finished = run_nmap(host, port, TLS_SCRIPTS, timeout=timeout)
    if not finished["ok"]:
        result["error"] = finished["error"] or "nmap without output"
        return result
    read = parse_tls(finished["xml"])
    if read["error"]:
        result["error"] = read["error"]
        return result
    result["reachable"] = True
    result["protocols"] = read["protocols"]
    result["least"] = read["least"]
    return result


def findings_tls(result):
    """What the protocol and cipher list says - wording ours, not nmap's grade."""
    result = result or {}
    if not result.get("tool", tool_present()):
        return [{"check": "tls-ciphers", "severity": "notice",
                 "text": ("nmap is not installed - the TLS protocols and ciphers "
                          "were not checked. Missing is not clean.")}]
    protocols = result.get("protocols") or {}
    if not result.get("reachable") or not protocols:
        return [{"check": "tls-ciphers", "severity": "notice",
                 "text": ("The TLS port was open, but its protocols and ciphers "
                          "could not be read: " + (result.get("error") or "no reason given")
                          + " - nothing was checked.")}]
    weak_protocols = [name for name in protocols if any(
        name.upper() == weak.upper() for weak in WEAK_PROTOCOLS)]
    weak_ciphers = []
    for name, ciphers in protocols.items():
        for cipher in ciphers:
            cipher_name = cipher.get("name") or ""
            strength = (cipher.get("strength") or "").upper()
            if strength in ("C", "D", "F") or any(
                    word in cipher_name.upper() for word in WEAK_CIPHER_WORDS):
                weak_ciphers.append(f"{name}: {cipher_name} ({strength or '?'})")
    if weak_protocols or weak_ciphers:
        teile = []
        if weak_protocols:
            teile.append("old protocols offered: " + ", ".join(sorted(weak_protocols)))
        if weak_ciphers:
            teile.append("weak ciphers: " + "; ".join(weak_ciphers[:6]))
        return [{"check": "tls-ciphers", "severity": "notice",
                 "text": ("The TLS service allows: " + ". ".join(teile) +
                          ". Turn those protocols and ciphers off where the client "
                          "accepts it.")}]
    namen = ", ".join(sorted(protocols))
    return [{"check": "tls-ciphers", "severity": "ok",
             "text": (f"The TLS service offers current protocols and ciphers only: "
                      f"{namen}" + (f" (least nmap strength: {result.get('least')})"
                                    if result.get("least") else "") + ".")}]


def probe_http(host, port=80, timeout=30):
    """Ask a web server which HTTP methods it allows (safe script, no login)."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "methods": None, "scripts": [], "tool": tool_present()}
    finished = run_nmap(host, port, HTTP_SCRIPTS, timeout=timeout)
    if not finished["ok"]:
        result["error"] = finished["error"] or "nmap without output"
        return result
    read = parse(finished["xml"])
    if read["error"]:
        result["error"] = read["error"]
        return result
    result["scripts"] = sorted(read["scripts"])
    tables = read["scripts"].get("http-methods")
    if not tables:
        result["error"] = "script http-methods delivered nothing"
        return result
    methoden = []
    for werte in tables.values():
        for wert in werte:
            if wert and wert not in methoden:
                methoden.append(wert.upper() if wert.isupper() else wert)
    result["reachable"] = bool(methoden)
    result["methods"] = sorted(methoden) if methoden else None
    if not methoden:
        result["error"] = "http-methods answered without a method list"
    return result

def findings_http(result):
    """What the method list says: common methods are fine, write methods are not."""
    result = result or {}
    if not result.get("tool", tool_present()):
        return [{"check": "http-methods", "severity": "notice",
                 "text": ("nmap is not installed - the HTTP methods were not "
                          "checked. Missing is not clean.")}]
    methoden = result.get("methods")
    if not result.get("reachable") or not methoden:
        return [{"check": "http-methods", "severity": "notice",
                 "text": ("The web port was open, but its HTTP methods could not "
                          "be read: " + (result.get("error") or "no reason given")
                          + " - nothing was checked.")}]
    risky = [m for m in methoden if m.upper() in HTTP_RISKY]
    if risky:
        return [{"check": "http-methods", "severity": "notice",
                 "text": ("The web server allows " + ", ".join(risky) + " "
                          "(methods: " + ", ".join(methoden) + "). PUT and DELETE "
                          "can change content, TRACE can echo request headers, "
                          "CONNECT can be abused as a proxy.")}]
    return [{"check": "http-methods", "severity": "ok",
             "text": ("The web server allows only common methods: "
                      + ", ".join(methoden) + ".")}]

def _smb_signing_aus_text(text):
    """Translate nmap's sentence into our three values."""
    low = (text or "").lower()
    if "required" in low and "not required" not in low:
        return "required"
    if "not required" in low or "but not required" in low:
        return "possible"
    if "not enabled" in low or "disabled" in low or "without signing" in low:
        return "none"
    return None


def probe_smb2_security(host, port=445, timeout=30):
    """Ask nmap's smb2-security-mode once - a cross-check for our own negotiate."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "tool": tool_present(), "signing": "unknown", "dialects": {},
              "text": ""}
    finished = run_nmap(host, port, SMB_SECURITY_SCRIPTS, timeout=timeout)
    if not finished["ok"]:
        result["error"] = finished["error"] or "nmap without output"
        return result
    read = parse(finished["xml"])
    if read["error"]:
        result["error"] = read["error"]
        return result
    tables = read["scripts"].get("smb2-security-mode")
    if tables is None:
        result["error"] = "script smb2-security-mode delivered nothing"
        return result
    values = {}
    for key, elements in tables.items():
        text = " ".join(elements).strip()
        if text:
            values[key] = text
    if not values:
        result["error"] = "smb2-security-mode answered without a message"
        return result
    result["reachable"] = True
    result["dialects"] = values
    first = next(iter(values.values()))
    result["text"] = first[:160]
    result["signing"] = _smb_signing_aus_text(first) or "unknown"
    return result


def findings_smb2_security(result, own_signing=None):
    """Cross-check against our own SMB negotiate; a contradiction is a notice."""
    result = result or {}
    if not result.get("tool", tool_present()):
        return [{"check": "smb-signing-nmap", "severity": "notice",
                 "text": ("nmap is not installed - the SMB signing cross-check "
                          "was not run. Missing is not clean.")}]
    if not result.get("reachable"):
        return [{"check": "smb-signing-nmap", "severity": "notice",
                 "text": ("The SMB2 security mode could not be read: "
                          + (result.get("error") or "no reason given")
                          + " - nothing was checked.")}]
    sign = result.get("signing") or "unknown"
    text = result.get("text") or ""
    if own_signing and sign != "unknown" and own_signing != sign:
        return [{"check": "smb-signing-nmap", "severity": "notice",
                 "text": (f"The two measurements disagree: our own negotiate says "
                          f"'{own_signing}', nmap's smb2-security-mode says "
                          f"'{sign}' ('{text}'). Measure again; do not trust one "
                          "of them alone.")}]
    if sign == "none":
        return [{"check": "smb-signing-nmap", "severity": "notice",
                 "text": (f"nmap confirms: SMB2 signing is off ('{text}').")}]
    if sign in ("possible", "required"):
        return [{"check": "smb-signing-nmap", "severity": "ok",
                 "text": (f"nmap confirms our measurement: signing '{sign}' "
                          f"('{text}').")}]
    return [{"check": "smb-signing-nmap", "severity": "notice",
             "text": ("smb2-security-mode answered, but its sentence could not be "
                      f"read as a signing state ('{text}').")}]


def probe_smb2_capabilities(host, port=445, timeout=30):
    """Which SMB2+ dialects and capabilities a server offers (nmap, safe)."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "tool": tool_present(), "dialects": {}}
    finished = run_nmap(host, port, SMB_CAP_SCRIPTS, timeout=timeout)
    if not finished["ok"]:
        result["error"] = finished["error"] or "nmap without output"
        return result
    read = parse(finished["xml"])
    if read["error"]:
        result["error"] = read["error"]
        return result
    tables = read["scripts"].get("smb2-capabilities")
    if tables is None:
        result["error"] = "script smb2-capabilities delivered nothing"
        return result
    dialects = {key: list(elements) for key, elements in tables.items()
                if key and elements}
    if not dialects:
        result["error"] = "smb2-capabilities answered without a dialect list"
        return result
    result["reachable"] = True
    result["dialects"] = dialects
    return result


def _smb_dialect_key(dialect):
    """'3.0.2' (our negotiate) -> '3:0:2' (nmap's key); None if unreadable."""
    parts = str(dialect or "").split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return ":".join(parts)


def findings_smb2_capabilities(result, own_dialect=None):
    """Cross-check: the dialect we negotiated must be in nmap's offered list."""
    result = result or {}
    if not result.get("tool", tool_present()):
        return [{"check": "smb2-capabilities", "severity": "notice",
                 "text": ("nmap is not installed - the SMB dialects and "
                          "capabilities were not checked. Missing is not clean.")}]
    dialects = result.get("dialects") or {}
    if not result.get("reachable") or not dialects:
        return [{"check": "smb2-capabilities", "severity": "notice",
                 "text": ("The SMB2 dialects and capabilities could not be read: "
                          + (result.get("error") or "no reason given")
                          + " - nothing was checked.")}]
    namen = ", ".join(sorted(dialects))
    key = _smb_dialect_key(own_dialect)
    if key and key not in dialects:
        return [{"check": "smb2-capabilities", "severity": "notice",
                 "text": (f"The two measurements disagree: our negotiate chose "
                          f"dialect {own_dialect}, nmap's smb2-capabilities does "
                          f"not list it (offered: {namen}). Measure again.")}]
    caps = []
    for capability in dialects.get(key or "", []):
        if capability and capability not in caps:
            caps.append(capability)
    text = f"nmap lists SMB dialects {namen}"
    if key:
        text += f" - our negotiated {own_dialect} is among them"
    if caps:
        text += f"; capabilities of {own_dialect}: {', '.join(caps)}"
        if any("encryption" in c.lower() for c in caps):
            text += " (SMB encryption offered - the protection against session tampering)"
    text += "."
    return [{"check": "smb2-capabilities", "severity": "ok", "text": text}]


def probe(host, port=STANDARD_PORT, timeout=90):
    """One SSH service, one measurement. Result as a dict."""
    result = {"host": host, "port": port, "reachable": False, "error": "",
              "algos": {}, "scripts": [], "tool": tool_present()}
    finished = run_nmap(host, port, timeout=timeout)
    if not finished["ok"]:
        result["error"] = finished["error"] or "nmap without output"
        return result
    read = parse(finished["xml"])
    if read["error"]:
        result["error"] = read["error"]
        return result
    result["scripts"] = sorted(read["scripts"])
    algos = read["scripts"].get("ssh2-enum-algos")
    if algos is None:
        result["error"] = "script ssh2-enum-algos delivered nothing"
        return result
    result["reachable"] = True
    result["algos"] = algos
    auth = read["scripts"].get("ssh-auth-methods")
    if auth:
        methoden = []
        for werte in auth.values():
            for wert in werte:
                if wert and wert not in methoden:
                    methoden.append(wert)
        result["auth_methods"] = sorted(methoden) if methoden else None
    else:
        result["auth_methods"] = None
    return result


def findings(result):
    """What follows from it - as lines a human can read."""
    result = result or {}
    if not result.get("tool", tool_present()):
        return [{"check": "ssh", "severity": "notice",
                 "text": ("nmap is not installed - the SSH algorithms were not "
                          "checked. Missing is not clean.")}]
    if not result.get("reachable"):
        return [{"check": "ssh", "severity": "notice",
                 "text": ("Port 22 was open, but the algorithms could not be read: " +
                          (result.get("error") or "no reason given") +
                          " - nothing was checked.")}]

    algos = result.get("algos") or {}
    lines = []
    weak = []
    for table, forbidden in WEAK.items():
        for value in algos.get(table) or []:
            if value in forbidden:
                weak.append(f"{READABLE.get(table, table)}: {value}")
    if weak:
        lines.append({"check": "ssh", "severity": "notice",
                      "text": ("The SSH service offers algorithms that are considered "
                               "broken (" + "; ".join(weak) + "). A network that "
                               "listens in can decrypt or hijack the session with "
                               "them.")})

    kex = algos.get("kex_algorithms") or []
    if kex and KEX_STRICT not in kex:
        lines.append({"check": "ssh", "severity": "notice",
                      "text": ("No strict-kex (Terrapin protection) negotiated - an "
                               "attacker in the network can push bytes into the session "
                               "before encryption starts.")})

    if "auth_methods" in result:
        methoden = result.get("auth_methods")
        if methoden is None:
            lines.append({"check": "ssh", "severity": "notice",
                          "text": ("Authentication methods could not be read "
                                   "(ssh-auth-methods delivered nothing) - not checked.")})
        elif "password" in methoden:
            lines.append({"check": "ssh", "severity": "notice",
                          "text": ("SSH offers password authentication (methods: "
                                   + ", ".join(methoden) +
                                   "). Key-only login would be safer: passwords can be "
                                   "guessed without leaving a footprint.")})
        else:
            lines.append({"check": "ssh", "severity": "ok",
                          "text": ("SSH does not offer password authentication (methods: "
                                   + ", ".join(methoden) + ").")})

    if not lines:
        lines.append({"check": "ssh", "severity": "ok",
                      "text": ("SSH offers current algorithms only and supports "
                               "strict-kex (Terrapin protection).")})
    return lines
