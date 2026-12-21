"""snmpcheck.py - ask a device on port 161 with the default community "public".

One SNMP v2c GET, community "public", for two standard read objects:
`sysDescr.0` (1.3.6.1.2.1.1.1.0) and `sysName.0` (1.3.6.1.2.1.1.5.0). Read
only - no walk, no set, no login. "public" is the factory default; a device
that answers it tells any stranger in the network what it is and what it
calls itself.

Outcomes:
    reachable   an answer came back; sys_descr / sys_name are filled
    no answer   the read timed out or the device refused it - this says
                nothing about other communities, so it is named, not hidden
    tool=False  snmpget is not installed; the finding says so
"""

import shutil
import subprocess

STANDARD_PORT = 161
COMMUNITY = "public"
OIDS = ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0")


def parse(output):
    """Read the values out of `snmpget -On` lines: OID = TYPE: value."""
    values = {}
    for line in (output or "").splitlines():
        if " = " not in line:
            continue
        oid, _sep, rest = line.partition(" = ")
        oid = oid.strip().lstrip(".")
        _typ, _colon, value = rest.partition(": ")
        value = " ".join((value if _colon else rest).split())
        if oid.endswith("1.3.6.1.2.1.1.1.0"):
            values["sys_descr"] = value[:200]
        elif oid.endswith("1.3.6.1.2.1.1.5.0"):
            values["sys_name"] = value[:120]
    return values


def probe(host, port=STANDARD_PORT, timeout=2, binary=None):
    """One SNMP GET with the default community. Never raises."""
    result = {"host": host, "port": port, "tool": False, "reachable": False,
              "sys_descr": "", "sys_name": "", "error": ""}
    path = binary if binary is not None else shutil.which("snmpget")
    if not path:
        result["error"] = "snmpget is not installed"
        return result
    result["tool"] = True
    command = [path, "-v2c", "-c", COMMUNITY, "-t", str(timeout), "-r", "1", "-On",
               f"{host}:{port}", *OIDS]
    try:
        done = subprocess.run(command, capture_output=True, text=True,
                              timeout=timeout * 3 + 5)
    except subprocess.TimeoutExpired:
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    output = (done.stdout or "") + (done.stderr or "")
    values = parse(done.stdout or "")
    if values and done.returncode == 0:
        result.update(values)
        result["reachable"] = True
        return result
    lines = [z for z in output.strip().splitlines() if z.strip()]
    result["error"] = lines[-1][:120] if lines else "no answer"
    return result


def findings(result):
    """What follows from it - worded as advice, not as a vulnerability."""
    result = result or {}
    if not result.get("tool"):
        return [{"check": "snmp", "severity": "notice",
                 "text": ("SNMP was not checked: snmpget is not installed on "
                          "the scanner.")}]
    if result.get("reachable"):
        teile = []
        if result.get("sys_descr"):
            teile.append(f"sysDescr '{result['sys_descr']}'")
        if result.get("sys_name"):
            teile.append(f"sysName '{result['sys_name']}'")
        text = ("SNMP answers the read with the default community 'public'")
        if teile:
            text += ": " + ", ".join(teile)
        text += (". It tells any stranger in the network what it is; restrict "
                 "SNMP to known managers or change the community.")
        return [{"check": "snmp", "severity": "notice", "text": text}]
    return [{"check": "snmp", "severity": "notice",
             "text": ("SNMP on port 161 did not answer the read with the default "
                      "community 'public' (" + (result.get("error") or "no answer")
                      + ") - that says nothing about other communities.")}]
