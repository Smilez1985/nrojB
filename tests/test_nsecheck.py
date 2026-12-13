"""nsecheck: nmaps sichere Skripte als Messung, nicht als Urteil.

Laeuft ohne Testrahmen:  python3 tests/test_nsecheck.py

Der Test laesst kein echtes nmap laufen (im Sandkasten gibt es keines, und ein
Test, der ein Netz braucht, ist kein Test). Er prueft drei Dinge:

  * die Kommandozeile - feste Skriptliste, nur `safe`, nichts Raetselndes,
  * das Lesen des XML (die Struktur stammt aus einer echten Ausgabe vom
    13.12.2026 gegen 192.0.2.11),
  * das Urteil: schwache Algorithmen, fehlendes strict-kex, sauberer Dienst,
    fehlendes Werkzeug.
"""

import os
import stat
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import nsecheck  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


XML_KOPF = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="0" version="7.95" xmloutputversion="1.05">
<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" method="table" conf="3"/>
<script id="ssh2-enum-algos" output="...">
<table key="kex_algorithms">{kex}</table>
<table key="server_host_key_algorithms">{hostkey}</table>
<table key="encryption_algorithms">{cipher}</table>
<table key="mac_algorithms">{mac}</table>
</script></port></ports></host></nmaprun>
'''


def xml(kex=(), hostkey=(), cipher=(), mac=()):
    elem = lambda werte: "".join(f"<elem>{w}</elem>" for w in werte)  # noqa: E731
    return XML_KOPF.format(kex=elem(kex), hostkey=elem(hostkey),
                           cipher=elem(cipher), mac=elem(mac))


def test_befehl_ist_fest_und_sicher():
    """Die Kommandozeile enthaelt nur die Skripte, die wir ausgewaehlt haben."""
    fehler = 0
    zeile = nsecheck.befehl("192.0.2.11", 22)
    fehler += pruefe(zeile[0] == "nmap", "nmap wird aufgerufen")
    fehler += pruefe(zeile[zeile.index("--script") + 1] == "ssh2-enum-algos",
                     "genau das eine Skript, keine Kategorie")
    fehler += pruefe(not any("vuln" in t or "brute" in t for t in zeile),
                     "kein 'vuln', kein 'brute' in der Zeile")
    fehler += pruefe(zeile[-1] == "192.0.2.11" and "-oX" in zeile,
                     "Ziel am Ende, XML auf stdout")
    return fehler


def test_schwache_algorithmen_werden_genannt():
    """sha1-KEX und ssh-rsa sind eine Aussage, kein Rauschen."""
    fehler = 0
    data = nsecheck.auswerten(xml(
        kex=["curve25519-sha256", "diffie-hellman-group14-sha1",
             "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-rsa", "ssh-ed25519"],
        cipher=["aes128-ctr"],
        mac=["hmac-sha2-256"]))
    ergebnis = {"host": "192.0.2.11", "port": 22, "erreichbar": True, "fehler": "",
                "werkzeug": True, "algos": data["skripte"]["ssh2-enum-algos"]}
    zeilen = nsecheck.befunde(ergebnis)
    text = " ".join(z["text"] for z in zeilen)
    fehler += pruefe("diffie-hellman-group14-sha1" in text, "schwacher KEX wird genannt")
    fehler += pruefe("ssh-rsa" in text, "schwacher Hostschlüssel wird genannt")
    fehler += pruefe(all(z["schwere"] == "hinweis" for z in zeilen), "als Hinweis, nicht als Alarm")
    return fehler


def test_fehlendes_strict_kex():
    """Ohne strict-kex bleibt Terrapin moeglich - das gehoert gesagt."""
    fehler = 0
    data = nsecheck.auswerten(xml(
        kex=["curve25519-sha256"], hostkey=["ssh-ed25519"],
        cipher=["chacha20-poly1305@openssh.com"], mac=["hmac-sha2-256"]))
    ergebnis = {"host": "192.0.2.11", "port": 22, "erreichbar": True, "fehler": "",
                "werkzeug": True, "algos": data["skripte"]["ssh2-enum-algos"]}
    zeilen = nsecheck.befunde(ergebnis)
    fehler += pruefe(any("Terrapin" in z["text"] for z in zeilen),
                     "Terrapin wird beim Namen genannt")
    return fehler


def test_sauberer_dienst_ist_ein_ok():
    fehler = 0
    data = nsecheck.auswerten(xml(
        kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"], cipher=["chacha20-poly1305@openssh.com"],
        mac=["hmac-sha2-256"]))
    ergebnis = {"host": "192.0.2.11", "port": 22, "erreichbar": True, "fehler": "",
                "werkzeug": True, "algos": data["skripte"]["ssh2-enum-algos"]}
    zeilen = nsecheck.befunde(ergebnis)
    fehler += pruefe(len(zeilen) == 1 and zeilen[0]["schwere"] == "ok",
                     "genau eine Zeile, und die ist 'ok'")
    return fehler


def test_fehlendes_werkzeug_ist_ein_befund():
    fehler = 0
    alt = nsecheck.shutil.which
    nsecheck.shutil.which = lambda *a, **k: None
    try:
        zeilen = nsecheck.befunde({"erreichbar": False})
    finally:
        nsecheck.shutil.which = alt
    fehler += pruefe(len(zeilen) == 1 and zeilen[0]["schwere"] == "hinweis",
                     "fehlendes nmap ergibt einen Hinweis, kein Schweigen")
    fehler += pruefe("nicht installiert" in zeilen[0]["text"],
                     "und der Text sagt warum")
    return fehler


def test_aufruf_ueber_ein_echtes_programm():
    """startet ein Ersatz-nmap: der Aufrufweg inklusive XML-Lesen funktioniert."""
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        pfad = os.path.join(tmp, "nmap")
        with open(pfad, "w", encoding="utf-8") as datei:
            datei.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + tmp + "/args\n")
            datei.write("cat " + tmp + "/antwort.xml\n")
        os.chmod(pfad, stat.S_IRWXU)
        with open(os.path.join(tmp, "antwort.xml"), "w", encoding="utf-8") as datei:
            datei.write(xml(kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                            hostkey=["ssh-ed25519"],
                            cipher=["chacha20-poly1305@openssh.com"],
                            mac=["hmac-sha2-256"]))
        alt = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + alt
        try:
            ergebnis = nsecheck.pruefe("192.0.2.11", timeout=10)
            with open(os.path.join(tmp, "args"), encoding="utf-8") as datei:
                argumente = datei.read().split()
        finally:
            os.environ["PATH"] = alt
    fehler += pruefe(ergebnis["erreichbar"], "Ergebnis ist lesbar")
    fehler += pruefe("ssh2-enum-algos" in argumente, "das Skript stand auf der Zeile")
    fehler += pruefe(ergebnis["algos"].get("kex_algorithms") ==
                     ["curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                     "die KEX-Liste kommt vollstaendig an")
    return fehler


def main():
    print("=== nmap-Skripte als Messung")
    fehler = 0
    for t in (test_befehl_ist_fest_und_sicher,
              test_schwache_algorithmen_werden_genannt,
              test_fehlendes_strict_kex,
              test_sauberer_dienst_ist_ein_ok,
              test_fehlendes_werkzeug_ist_ein_befund,
              test_aufruf_ueber_ein_echtes_programm):
        print(f"--- {t.__name__}")
        fehler += t()
    print("=== " + ("alles in Ordnung" if not fehler else f"{fehler} FEHLER"))
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
