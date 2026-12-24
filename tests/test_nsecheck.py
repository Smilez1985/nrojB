"""nsecheck: nmap's safe scripts as a measurement, not as a verdict.

Runs without a test framework:  python3 tests/test_nsecheck.py

No real nmap runs here (the sandbox has none, and a test that needs a network is
not a test). Three things are checked:

  * the command line - fixed script list, `safe` only, nothing guessed,
  * reading the XML (the structure comes from a real run on 2026-12-13),
  * the verdict: weak algorithms, missing strict-kex, a clean service, a missing
    tool.
"""

import os
import stat
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import nsecheck  # noqa: E402


def check(condition, text):
    print(('  OK   ' if condition else '  FAIL ') + text)
    return 0 if condition else 1


XML_HEAD = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" method="table" conf="3"/>
<script id="ssh2-enum-algos" output="...">
<table key="kex_algorithms">{kex}</table>
<table key="server_host_key_algorithms">{hostkey}</table>
<table key="encryption_algorithms">{cipher}</table>
<table key="mac_algorithms">{mac}</table>
</script>{auth}</port></ports></host></nmaprun>
'''


AUTH_SCRIPT = ('<script id="ssh-auth-methods" output="...">'
               '<table key="Supported authentication methods">{elems}</table></script>')

def xml(kex=(), hostkey=(), cipher=(), mac=(), auth=None):
    elems = lambda values: "".join(f"<elem>{v}</elem>" for v in values)  # noqa: E731
    auth_block = ""
    if auth is not None:
        auth_block = AUTH_SCRIPT.format(elems=elems(auth))
    return XML_HEAD.format(kex=elems(kex), hostkey=elems(hostkey),
                           cipher=elems(cipher), mac=elems(mac), auth=auth_block)

def _result(kex=(), hostkey=(), cipher=(), mac=(), auth=None):
    data = nsecheck.parse(xml(kex, hostkey, cipher, mac, auth))
    result = {"host": "192.0.2.11", "port": 22, "reachable": True, "error": "",
              "tool": True, "algos": data["scripts"]["ssh2-enum-algos"]}
    if auth is not None:
        result["auth_methods"] = sorted(data["scripts"].get("ssh-auth-methods", {}).get(
            "Supported authentication methods", [])) or None
    return result

def test_command_is_fixed_and_safe():
    """The command line contains only the scripts we picked."""
    failures = 0
    line = nsecheck.command("192.0.2.11", 22)
    failures += check(line[0] == "nmap", "nmap is called")
    failures += check(line[line.index("--script") + 1] == "ssh2-enum-algos,ssh-auth-methods",
                      "exactly the two picked scripts, no category")
    failures += check(not any("vuln" in part or "brute" in part for part in line),
                      "no 'vuln', no 'brute' in the line")
    failures += check(line[-1] == "192.0.2.11" and "-oX" in line,
                      "target at the end, XML on stdout")
    return failures


def test_weak_algorithms_are_named():
    """SHA-1 KEX and ssh-rsa are a statement, not noise."""
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "diffie-hellman-group14-sha1",
             "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-rsa", "ssh-ed25519"],
        cipher=["aes128-ctr"],
        mac=["hmac-sha2-256"]))
    text = " ".join(line["text"] for line in lines)
    failures += check("diffie-hellman-group14-sha1" in text, "weak KEX is named")
    failures += check("ssh-rsa" in text, "weak host key is named")
    failures += check(all(line["severity"] == "notice" for line in lines),
                      "as a notice, not an alarm")
    return failures


def test_missing_strict_kex():
    """Without strict-kex Terrapin stays possible - that belongs in the report."""
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256"], hostkey=["ssh-ed25519"],
        cipher=["chacha20-poly1305@openssh.com"], mac=["hmac-sha2-256"]))
    failures += check(any("Terrapin" in line["text"] for line in lines),
                      "Terrapin is named")
    return failures


def test_clean_service_is_an_ok():
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"], cipher=["chacha20-poly1305@openssh.com"],
        mac=["hmac-sha2-256"]))
    failures += check(len(lines) == 1 and lines[0]["severity"] == "ok",
                      "exactly one line, and it is 'ok'")
    return failures


def test_missing_tool_is_a_finding():
    failures = 0
    lines = nsecheck.findings({"reachable": False, "tool": False})
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice",
                      "a missing nmap yields a notice, not silence")
    failures += check("not installed" in lines[0]["text"],
                      "and the text says why")
    return failures


def test_call_through_a_real_program():
    """Starts a stand-in nmap: the call path including XML reading works."""
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml(kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                             hostkey=["ssh-ed25519"],
                             cipher=["chacha20-poly1305@openssh.com"],
                             mac=["hmac-sha2-256"]))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe("192.0.2.11", timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"], "the result is readable")
    failures += check(any("ssh2-enum-algos" in a for a in arguments),
                      "the script was on the line")
    failures += check(result["algos"].get("kex_algorithms") ==
                      ["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                      "the KEX list arrives complete")
    return failures


def test_auth_methods():
    """Which login methods are offered, without logging in."""
    failures = 0
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"], cipher=["chacha20-poly1305@openssh.com"],
        mac=["hmac-sha2-256"], auth=["publickey", "password"]))
    failures += check(any(line["severity"] == "notice" and "password authentication" in line["text"]
                          for line in lines),
                      "password authentication is a notice")
    lines = nsecheck.findings(_result(
        kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"], cipher=["chacha20-poly1305@openssh.com"],
        mac=["hmac-sha2-256"], auth=["publickey"]))
    failures += check(any(line["severity"] == "ok" and "does not offer password" in line["text"]
                          for line in lines),
                      "publickey only is an ok")
    lines = nsecheck.findings({"reachable": True, "tool": True, "algos": {},
                               "auth_methods": None})
    failures += check(any("could not be read" in line["text"] for line in lines),
                      "a missing ssh-auth-methods answer is named")
    return failures


XML_HTTP = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http" method="table" conf="3"/>
<script id="http-methods" output="...">
<table key="Supported Methods">{elems}</table>
</script></port></ports></host></nmaprun>
'''

def xml_http(methods):
    elems = "".join(f"<elem>{m}</elem>" for m in methods)
    return XML_HTTP.format(elems=elems)

def test_http_methods():
    """http-methods: common methods are ok, write methods are a notice."""
    failures = 0
    data = nsecheck.parse(xml_http(["GET", "HEAD", "POST", "OPTIONS"]))
    failures += check(data["scripts"]["http-methods"]["Supported Methods"]
                      == ["GET", "HEAD", "POST", "OPTIONS"],
                      "the method list is read from the XML")
    result = {"host": "192.0.2.11", "port": 80, "reachable": True, "error": "",
              "tool": True, "methods": ["GET", "HEAD", "POST", "OPTIONS"]}
    lines = nsecheck.findings_http(result)
    failures += check(len(lines) == 1 and lines[0]["check"] == "http-methods"
                      and lines[0]["severity"] == "ok",
                      "common methods only is an ok")
    lines = nsecheck.findings_http(dict(result, methods=["GET", "PUT", "DELETE", "TRACE"]))
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "PUT, DELETE, TRACE" in lines[0]["text"],
                      "PUT/DELETE/TRACE are a notice and named")
    lines = nsecheck.findings_http({"tool": False})
    failures += check(len(lines) == 1 and "nmap is not installed" in lines[0]["text"],
                      "a missing nmap is a finding")
    lines = nsecheck.findings_http({"tool": True, "reachable": False,
                                    "error": "script http-methods delivered nothing"})
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "nothing was checked" in lines[0]["text"],
                      "an empty answer is named as not checked")
    failures += check("http-methods" in nsecheck.command("192.0.2.11", 80, nsecheck.HTTP_SCRIPTS),
                      "the HTTP probe uses http-methods only")
    return failures


def test_http_probe_call():
    """probe_http through a stand-in nmap: the whole path incl. XML reading."""
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml_http(["GET", "HEAD", "PUT"]))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe_http("192.0.2.11", 80, timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"] and result["methods"] == ["GET", "HEAD", "PUT"],
                      f"the method list arrives: {result.get('methods')}")
    failures += check("http-methods" in arguments and "80" in arguments,
                      "the port and the script were on the line")
    return failures


XML_TLS = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" method="table" conf="3"/>
<script id="ssl-enum-ciphers" output="...">
{table_block}
<elem key="least strength">{least}</elem>
</script></port></ports></host></nmaprun>
'''

def _tls_protocol(proto, ciphers):
    rows = "".join(
        '<table><elem key="kex_info">ecdh_x25519</elem>'
        '<elem key="name">%s</elem><elem key="strength">%s</elem></table>' % (name, strength)
        for name, strength in ciphers)
    return ('<table key="%s"><table key="ciphers">%s</table>'
            '<elem key="cipher preference">server</elem></table>' % (proto, rows))

def xml_tls(protocols, least="A"):
    block = "".join(_tls_protocol(name, ciphers) for name, ciphers in protocols.items())
    return XML_TLS.format(table_block=block, least=least)

def test_tls_ciphers():
    """ssl-enum-ciphers: protocols and cipher strength, wording ours."""
    failures = 0
    data = nsecheck.parse_tls(xml_tls({
        "TLSv1.3": [("TLS_AES_128_GCM_SHA256", "A")],
        "TLSv1.2": [("ECDHE-RSA-AES256-GCM-SHA384", "A"), ("DES-CBC3-SHA", "C")],
    }, least="C"))
    failures += check(sorted(data["protocols"]) == ["TLSv1.2", "TLSv1.3"],
                      f"both protocols are read: {list(data['protocols'])}")
    failures += check(data["protocols"]["TLSv1.2"][1] == {"name": "DES-CBC3-SHA", "strength": "C"},
                      "cipher name and strength are kept")
    failures += check(data["least"] == "C", "the least strength is read")
    clean = {"host": "192.0.2.11", "port": 443, "reachable": True, "error": "",
             "tool": True, "least": "A",
             "protocols": data["protocols"]}
    clean["protocols"] = {"TLSv1.3": [{"name": "TLS_AES_128_GCM_SHA256", "strength": "A"}],
                          "TLSv1.2": [{"name": "ECDHE-RSA-AES256-GCM-SHA384", "strength": "A"}]}
    lines = nsecheck.findings_tls(clean)
    failures += check(len(lines) == 1 and lines[0]["check"] == "tls-ciphers"
                      and lines[0]["severity"] == "ok" and "TLSv1.2, TLSv1.3" in lines[0]["text"],
                      "current protocols and A ciphers are an ok")
    weak = dict(clean, protocols={"TLSv1.0": [{"name": "DES-CBC3-SHA", "strength": "C"}]})
    lines = nsecheck.findings_tls(weak)
    failures += check(len(lines) == 1 and lines[0]["severity"] == "notice"
                      and "TLSv1.0" in lines[0]["text"] and "DES-CBC3-SHA" in lines[0]["text"],
                      "old protocol and weak cipher are a notice and named")
    rc4 = dict(clean, protocols={"TLSv1.2": [{"name": "RC4-SHA", "strength": "A"}]})
    failures += check(nsecheck.findings_tls(rc4)[0]["severity"] == "notice",
                      "a weak cipher name counts even with a high letter")
    failures += check("nmap is not installed" in nsecheck.findings_tls({"tool": False})[0]["text"],
                      "a missing nmap is a finding")
    failures += check("nothing was checked" in nsecheck.findings_tls(
        {"tool": True, "reachable": False, "error": "script ssl-enum-ciphers delivered nothing"})[0]["text"],
        "an empty answer is named as not checked")
    return failures


def test_tls_probe_call():
    """probe_tls through a stand-in nmap: the whole path incl. XML reading."""
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml_tls({"TLSv1.3": [("TLS_AES_128_GCM_SHA256", "A")]}))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe_tls("192.0.2.11", 443, timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"] and "TLSv1.3" in result["protocols"],
                      f"protocols arrive: {list(result.get('protocols', {}))}")
    failures += check("ssl-enum-ciphers" in arguments and "443" in arguments,
                      "the port and the script were on the line")
    return failures


XML_SMB = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" method="table" conf="3"/></port></ports>
<hostscript><script id="smb2-security-mode" output="...">
<table key="3:1:1"><elem>{text}</elem></table>
</script></hostscript></host></nmaprun>
'''

def xml_smb(text):
    return XML_SMB.format(text=text)

def test_smb2_security_mode():
    """smb2-security-mode: a cross-check for our own negotiate."""
    failures = 0
    data = nsecheck.parse(xml_smb("Message signing enabled but not required"))
    failures += check(data["scripts"]["smb2-security-mode"]["3:1:1"]
                      == ["Message signing enabled but not required"],
                      "the sentence is read from the hostscript table")
    base = {"host": "192.0.2.11", "port": 445, "reachable": True, "error": "",
            "tool": True, "signing": "possible", "dialects": {"3:1:1": "x"},
            "text": "Message signing enabled but not required"}
    lines = nsecheck.findings_smb2_security(base, own_signing="possible")
    failures += check(len(lines) == 1 and lines[0]["check"] == "smb-signing-nmap"
                      and lines[0]["severity"] == "ok",
                      "same value from both sides is an ok")
    lines = nsecheck.findings_smb2_security(dict(base, signing="required",
                                                 text="Message signing enabled and required"),
                                            own_signing="possible")
    failures += check(lines[0]["severity"] == "notice" and "disagree" in lines[0]["text"],
                      "a contradiction between the two measurements is a notice")
    lines = nsecheck.findings_smb2_security(dict(base, signing="none",
                                                 text="Message signing disabled"), own_signing="none")
    failures += check(lines[0]["severity"] == "notice" and "signing is off" in lines[0]["text"],
                      "no signing at all is a notice")
    failures += check("nmap is not installed" in nsecheck.findings_smb2_security({"tool": False})[0]["text"],
                      "a missing nmap is a finding")
    failures += check("nothing was checked" in nsecheck.findings_smb2_security(
        {"tool": True, "reachable": False, "error": "script smb2-security-mode delivered nothing"})[0]["text"],
        "an empty answer is named as not checked")
    failures += check(nsecheck._smb_signing_aus_text("Message signing enabled and required") == "required"
                      and nsecheck._smb_signing_aus_text("Message signing enabled but not required") == "possible"
                      and nsecheck._smb_signing_aus_text("Message signing disabled") == "none",
                      "the three sentences map to the three values")
    return failures


def test_smb2_probe_call():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml_smb("Message signing enabled but not required"))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe_smb2_security("192.0.2.11", 445, timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"] and result["signing"] == "possible",
                      f"signing arrives: {result.get('signing')}")
    failures += check("smb2-security-mode" in arguments and "445" in arguments,
                      "the port and the script were on the line")
    return failures


XML_CAPS = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" method="table" conf="3"/></port></ports>
<hostscript><script id="smb2-capabilities" output="...">
{tables}
</script></hostscript></host></nmaprun>
'''

def xml_caps(dialects):
    tables = "".join(
        '<table key="%s">%s</table>' % (key, "".join(f"<elem>{c}</elem>" for c in caps))
        for key, caps in dialects.items())
    return XML_CAPS.format(tables=tables)


def test_smb2_capabilities():
    """smb2-capabilities: dialect list cross-checked with our negotiated dialect."""
    failures = 0
    data = nsecheck.parse(xml_caps({"3:0:2": ["Distributed File System", "Leasing"],
                                    "3:1:1": ["Distributed File System", "Encryption"]}))
    failures += check(data["scripts"]["smb2-capabilities"]["3:0:2"]
                      == ["Distributed File System", "Leasing"],
                      "dialect tables are read from the hostscript")
    result = {"host": "192.0.2.11", "port": 445, "reachable": True, "error": "",
              "tool": True,
              "dialects": {"3:0:2": ["Distributed File System", "Leasing"],
                           "3:1:1": ["Distributed File System", "Encryption"]}}
    lines = nsecheck.findings_smb2_capabilities(result, own_dialect="3.0.2")
    failures += check(len(lines) == 1 and lines[0]["check"] == "smb2-capabilities"
                      and lines[0]["severity"] == "ok"
                      and "3.0.2" in lines[0]["text"]
                      and "Leasing" in lines[0]["text"],
                      "our dialect found in nmap's list -> ok with capabilities")
    lines = nsecheck.findings_smb2_capabilities(result, own_dialect="3.1.1")
    failures += check("encryption offered" in lines[0]["text"].lower(),
                      "an offered encryption capability is named")
    lines = nsecheck.findings_smb2_capabilities(result, own_dialect="2.0.2")
    failures += check(lines[0]["severity"] == "notice" and "disagree" in lines[0]["text"],
                      "a dialect missing from nmap's list is a notice")
    failures += check("nmap is not installed" in
                      nsecheck.findings_smb2_capabilities({"tool": False})[0]["text"],
                      "a missing nmap is a finding")
    failures += check("nothing was checked" in nsecheck.findings_smb2_capabilities(
        {"tool": True, "reachable": False, "error": "script smb2-capabilities delivered nothing"})[0]["text"],
        "an empty answer is named as not checked")
    failures += check(nsecheck._smb_dialect_key("3.0.2") == "3:0:2"
                      and nsecheck._smb_dialect_key("") is None
                      and nsecheck._smb_dialect_key("3.0") is None,
                      "dialect keys map and reject nonsense")
    return failures


def test_smb2_caps_probe_call():
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "nmap")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            handle.write("cat " + tmp + "/answer.xml\n")
        os.chmod(path, stat.S_IRWXU)
        with open(os.path.join(tmp, "answer.xml"), "w", encoding="utf-8") as handle:
            handle.write(xml_caps({"3:0:2": ["Distributed File System"]}))
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old
        try:
            result = nsecheck.probe_smb2_capabilities("192.0.2.11", 445, timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as handle:
                arguments = handle.read().split()
        finally:
            os.environ["PATH"] = old
    failures += check(result["reachable"] and "3:0:2" in result["dialects"],
                      f"dialect list arrives: {list(result.get('dialects', {}))}")
    failures += check("smb2-capabilities" in arguments and "445" in arguments,
                      "the port and the script were on the line")
    return failures


def main():
    print("=== nmap scripts as a measurement")
    failures = 0
    for test in (test_command_is_fixed_and_safe, test_weak_algorithms_are_named,
                 test_missing_strict_kex, test_clean_service_is_an_ok,
                 test_missing_tool_is_a_finding, test_call_through_a_real_program,
                 test_auth_methods, test_http_methods, test_http_probe_call,
                 test_tls_ciphers, test_tls_probe_call,
                 test_smb2_security_mode, test_smb2_probe_call,
                 test_smb2_capabilities, test_smb2_caps_probe_call):
        print(f"--- {test.__name__}")
        failures += test()
    print("=== " + ("all good" if not failures else f"{failures} FAILURES"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
