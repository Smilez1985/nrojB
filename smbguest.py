"""smbguest.py - ask an SMB server whether anonymous guest login is allowed.

One session setup without a user, one share list request - nothing else. No
file is opened, listed or written, so the check stays read-only in the
smallest sense.

`smbclient` does the protocol (it is part of the installer):
`smbclient -N -g -L //<host> -p <port>`. `-N` means no password (a null
session), `-g` makes the output one line per share: `type|name|comment`.

Outcomes:
    True   the anonymous session was accepted and a share list came back
    False  the server refused the anonymous session (ACCESS_DENIED,
           LOGON_FAILURE, session setup failed, ...)
    None   nothing could be measured: smbclient missing, time out, or an
           error that is neither acceptance nor a refusal

This step is an explicit exception to "no login": the owner allowed it on
19.12.2026 (design 9b, SMB). An anonymous session carries no credentials,
but it is a session - hence named in the design and the roadmap instead of
hiding in the code.
"""

import shutil
import subprocess

STANDARD_PORT = 445
STANDARD_TIMEOUT = 8

_REFUSED = (
    "NT_STATUS_ACCESS_DENIED",
    "NT_STATUS_LOGON_FAILURE",
    "NT_STATUS_ACCOUNT_RESTRICTION",
    "NT_STATUS_NO_SUCH_USER",
    "NT_STATUS_WRONG_PASSWORD",
    "session setup failed",
)

_NETWORK_ERRORS = (
    "NT_STATUS_CONNECTION_REFUSED",
    "NT_STATUS_HOST_UNREACHABLE",
    "NT_STATUS_IO_TIMEOUT",
    "NT_STATUS_CONNECTION_RESET",
    "Failed to connect",
    "Connection to",
)


def _teile(zeile):
    """Split one -g line at '|', honouring the '\\|' escape."""
    felder, aktuell, i = [], "", 0
    while i < len(zeile):
        if zeile[i] == "\\" and i + 1 < len(zeile) and zeile[i + 1] == "|":
            aktuell += "|"
            i += 2
            continue
        if zeile[i] == "|":
            felder.append(aktuell)
            aktuell = ""
        else:
            aktuell += zeile[i]
        i += 1
    felder.append(aktuell)
    return felder


def parse_shares(output):
    """Read the -g share lines: names of Disk and Print shares, no IPC$."""
    shares = []
    for zeile in (output or "").splitlines():
        if "|" not in zeile:
            continue
        felder = _teile(zeile.strip())
        if len(felder) < 2:
            continue
        art, name = felder[0].strip(), felder[1].strip()
        if art not in ("Disk", "Print") or not name or name == "IPC$":
            continue
        if name not in shares:
            shares.append(name[:60])
    return shares


def probe(host, port=STANDARD_PORT, timeout=STANDARD_TIMEOUT, binary=None):
    """Ask once whether an anonymous session is accepted. Never raises."""
    result = {"host": host, "port": port, "tool": False, "guest": None,
              "shares": [], "error": ""}
    path = binary if binary is not None else shutil.which("smbclient")
    if not path:
        result["error"] = "smbclient is not installed"
        return result
    result["tool"] = True
    try:
        done = subprocess.run(
            [path, "-N", "-g", "-L", f"//{host}", "-p", str(port)],
            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        result["error"] = "timeout"
        return result
    except OSError as error:
        result["error"] = str(error)[:80]
        return result
    output = (done.stdout or "") + (done.stderr or "")
    if done.returncode == 0:
        result["guest"] = True
        result["shares"] = parse_shares(done.stdout or "")
        return result
    if any(marker in output for marker in _REFUSED):
        result["guest"] = False
        result["error"] = "anonymous session refused"
        return result
    if any(marker in output for marker in _NETWORK_ERRORS):
        result["error"] = output.strip().splitlines()[-1][:120] if output.strip() else "no answer"
        return result
    result["error"] = output.strip().splitlines()[-1][:120] if output.strip() else f"smbclient exit {done.returncode}"
    return result


def findings(result):
    """What follows from it - worded as advice, not as a vulnerability."""
    result = result or {}
    if not result.get("tool"):
        return [{"check": "guest", "severity": "notice",
                 "text": ("Guest access was not checked: smbclient is not "
                          "installed on the scanner.")}]
    if result.get("guest") is True:
        shares = result.get("shares") or []
        if shares:
            liste = ", ".join(shares[:8]) + (" ..." if len(shares) > 8 else "")
            suffix = f" and listed {len(shares)} share(s): {liste}."
        else:
            suffix = " (no Disk or Print share was listed)."
        return [{"check": "guest", "severity": "notice",
                 "text": ("Anonymous guest login is allowed: a session without a "
                          "user was accepted" + suffix +
                          " Whether the shares can be read was not tested.")}]
    if result.get("guest") is False:
        return [{"check": "guest", "severity": "ok",
                 "text": "Anonymous guest login is refused."}]
    reason = result.get("error") or "no reason given"
    return [{"check": "guest", "severity": "notice",
             "text": (f"Guest access could not be determined: {reason}.")}]
