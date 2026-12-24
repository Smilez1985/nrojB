"""Prüfer: SMB-Signierung und Web-Oberflächen über das ganze Netz.

Laeuft ohne Testrahmen:  python3 tests/test_pruefer.py

Der Anlass: `smbcheck` und `webcheck` gab es seit dem 04.12.2026, aber niemand
rief sie auf. Sie lieferten JSON an der Konsole und schwiegen sonst -- kein Lauf
über alle Hosts, keine Zeile in Befunden oder Bericht. Ein Werkzeug, das niemand
aufruft, ist ein Kommentar.

Geprueft wird hier das Verhalten des Laufs, nicht das SMB-Protokoll (das macht
tests/test_smbcheck.py): welche Hosts werden angefasst, was landet in der Ablage,
was steht im Bericht.
"""

import json
import os
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import checker  # noqa: E402
import report  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class Zaehler:
    """Ersatz fuer smbcheck/webcheck: zaehlt Aufrufe, gibt feste Antworten."""

    def __init__(self, smb=None, web=None, dns=None, ssh=None, guest=None):
        self.smb_aufrufe, self.web_aufrufe, self.dns_aufrufe = [], [], []
        self.ssh_aufrufe = []
        self.ssh_antwort = ssh or {"host": "x", "port": 22, "reachable": True,
                                   "error": "", "tool": True,
                                   "algos": {"kex_algorithms": ["curve25519-sha256",
                                                                "kex-strict-s-v00@openssh.com"],
                                             "server_host_key_algorithms": ["ssh-ed25519"],
                                             "encryption_algorithms": ["aes256-ctr"],
                                             "mac_algorithms": ["hmac-sha2-256"]},
                                   "scripts": ["ssh2-enum-algos"]}
        self.dns_antwort = dns or {"host": "x", "port": 53, "reachable": True,
                                   "error": "", "recursion": "open",
                                   "dnssec": "not", "version": None,
                                   "control_name": "example.com",
                                   "rebind": {"private": "filtered",
                                              "loopback": "filtered",
                                              "linklocal": "filtered"}}
        self.smb_antwort = smb or {"reachable": True, "signing": "possible",
                                   "dialect": "3.0.2", "security_mode": 1}
        self.guest_aufrufe = []
        self.guest_antwort = guest or {"tool": True, "guest": False, "shares": [],
                                       "error": "anonymous session refused"}
        self.signing_aufrufe = []
        self.signing_antwort = {"reachable": True, "dialect": "3.1.1",
                                "signing_algorithms": ["AES-128-CMAC", "AES-128-GMAC"],
                                "encryption_ciphers": ["AES-128-GCM"], "error": ""}
        self.channel_aufrufe = []
        self.channel_antwort = {"host": "x", "port": 445, "reachable": True,
                                "session": "guest", "interfaces": [], "error": ""}
        self.smb2_aufrufe = []
        self.smb2_antwort = {"host": "x", "port": 445, "reachable": True, "error": "",
                             "tool": True, "signing": "possible", "dialects": {},
                             "text": "Message signing enabled but not required"}
        self.caps_aufrufe = []
        self.caps_antwort = {"host": "x", "port": 445, "reachable": True, "error": "",
                             "tool": True,
                             "dialects": {"3:0:2": ["Distributed File System", "Leasing"],
                                          "3:1:1": ["Distributed File System", "Encryption"]}}
        self.http_aufrufe = []
        self.http_antwort = {"host": "x", "port": 80, "reachable": True, "error": "",
                             "tool": True, "methods": ["GET", "HEAD", "POST", "OPTIONS"]}
        self.tls_aufrufe = []
        self.tls_antwort = {"host": "x", "port": 443, "reachable": True, "error": "",
                            "tool": True, "least": "A",
                            "protocols": {"TLSv1.3": [{"name": "TLS_AES_128_GCM_SHA256",
                                                       "strength": "A"}]}}
        self.web_antwort = web or {"host": "x", "port": 80, "erreichbar": True,
                                   "tls": None, "http": {"status": 200, "titel": "Test",
                                                         "anzeige": True,
                                                         "hinweise": []}}

    def smb(self, host, port=445, timeout=4):
        self.smb_aufrufe.append((host, port))
        return dict(self.smb_antwort)

    def web(self, host, port, timeout=4, mit_tls=None):
        self.web_aufrufe.append((host, port))
        antwort = json.loads(json.dumps(self.web_antwort))
        antwort["port"] = port
        return antwort

    def ssh(self, host, port=22, timeout=4):
        self.ssh_aufrufe.append((host, port))
        return json.loads(json.dumps(self.ssh_antwort))

    def guest(self, host, port=445, timeout=8, binary=None):
        self.guest_aufrufe.append((host, port))
        return json.loads(json.dumps(self.guest_antwort))

    def signing(self, host, port=445, timeout=4):
        self.signing_aufrufe.append((host, port))
        return json.loads(json.dumps(self.signing_antwort))

    def channel(self, host, port=445, timeout=4):
        self.channel_aufrufe.append((host, port))
        return json.loads(json.dumps(self.channel_antwort))

    def smb2(self, host, port=445, timeout=30):
        self.smb2_aufrufe.append((host, port))
        return json.loads(json.dumps(self.smb2_antwort))

    def caps(self, host, port=445, timeout=30):
        self.caps_aufrufe.append((host, port))
        return json.loads(json.dumps(self.caps_antwort))

    def http_methods(self, host, port=80, timeout=30):
        self.http_aufrufe.append((host, port))
        return json.loads(json.dumps(self.http_antwort))

    def tls(self, host, port=443, timeout=45):
        self.tls_aufrufe.append((host, port))
        return json.loads(json.dumps(self.tls_antwort))

    def dns(self, host, port=53, timeout=4):
        self.dns_aufrufe.append((host, port))
        antwort = json.loads(json.dumps(self.dns_antwort))
        antwort["host"], antwort["port"] = host, port
        return antwort


def mit_ersatz(zaehler):
    checker.smbcheck.probe = zaehler.smb
    checker.smbcheck.probe_signing_capabilities = zaehler.signing
    checker.smbchannel.query = zaehler.channel
    checker.smbguest.probe = zaehler.guest
    checker.nsecheck.probe_smb2_security = zaehler.smb2
    checker.nsecheck.probe_smb2_capabilities = zaehler.caps
    checker.nsecheck.probe_http = zaehler.http_methods
    checker.nsecheck.probe_tls = zaehler.tls
    checker.webcheck.pruefe = zaehler.web
    checker.dnscheck.probe = zaehler.dns
    checker.nsecheck.probe = zaehler.ssh


def test_ssh_wird_nach_den_algorithmen_gefragt():
    """Port 22 offen: nmap liest die Algorithmen, das Urteil kommt von uns."""
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.40", ["22"])
    fehler += pruefe([a[0] for a in zaehler.ssh_aufrufe] == ["192.0.2.40"],
                     f"22 wird geprueft (war: {zaehler.ssh_aufrufe})")
    fehler += pruefe(len(zeilen) == 1 and zeilen[0]["check"] == "ssh"
                     and zeilen[0]["severity"] == "ok",
                     "ein sauberer Dienst ergibt genau eine 'ok'-Zeile")
    fehler += pruefe(not zaehler.smb_aufrufe and not zaehler.web_aufrufe,
                     "kein SMB- und kein Web-Aufruf auf diesem Host")
    return fehler


def test_dns_wird_geprueft():
    """Ein Host mit offenem Port 53 wird gefragt, und zwar nach seiner Antwort."""
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.30", ["53"])
    fehler += pruefe([a[0] for a in zaehler.dns_aufrufe] == ["192.0.2.30"],
                     f"53 wird geprueft (war: {zaehler.dns_aufrufe})")
    fehler += pruefe(any(z["check"] == "dns" and "DNSSEC" in z["text"] for z in zeilen),
                     "die fehlende DNSSEC-Pruefung landet als Zeile")
    fehler += pruefe(not zaehler.smb_aufrufe and not zaehler.web_aufrufe,
                     "kein SMB- und kein Web-Aufruf auf diesem Host")

    zaehler = Zaehler()
    mit_ersatz(zaehler)
    ergebnis = checker.sammle([{"IPs": "192.0.2.31", "Alive": "1", "Ports": "53"}],
                              timeout=1)
    fehler += pruefe(ergebnis["hosts_geprueft"] == 1,
                     "sammle nimmt einen Host mit nur 53 auf")
    fehler += pruefe(len(ergebnis["befunde"]) >= 1
                     and all(b["ip"] == "192.0.2.31" for b in ergebnis["befunde"]),
                     "und schreibt sie unter der richtigen IP")
    return fehler


def test_nur_wo_der_port_offen_ist():
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.10", ["3306", "139"])
    fehler += pruefe(zeilen == [], "Host ohne SMB/Web/DNS/SSH bekommt keine Pruefung")
    fehler += pruefe(not zaehler.smb_aufrufe and not zaehler.web_aufrufe,
                     "kein einziger Netzaufruf auf Verdacht")

    zeilen = checker.pruefe_host("192.0.2.10", ["445"])
    fehler += pruefe([a[1] for a in zaehler.smb_aufrufe] == [445], "445 wird geprueft")
    fehler += pruefe([z["check"] for z in zeilen]
                     == ["smb", "smb-signing-algorithms", "smb-signing-nmap",
                         "smb2-capabilities", "guest"],
                     f"und liefert SMB-, Signing-Algorithmen-, nmap-Abgleich-, "
                     f"Capabilities- und Gast-Zeile "
                     f"(war: {[z['check'] for z in zeilen]})")
    abgleich = [z for z in zeilen if z["check"] == "smb-signing-nmap"]
    fehler += pruefe(bool(abgleich) and abgleich[0]["severity"] == "ok",
                     "gleiche Messung von nmap bestaetigt -> ok")
    caps = [z for z in zeilen if z["check"] == "smb2-capabilities"]
    fehler += pruefe(bool(caps) and caps[0]["severity"] == "ok"
                     and "3.0.2" in caps[0]["text"],
                     "Capabilities-Zeile bestaetigt unseren Dialekt")
    return fehler


def test_smb_abgleich_widerspruch_ist_notice():
    fehler = 0
    zaehler = Zaehler()
    zaehler.smb2_antwort = {"host": "x", "port": 445, "reachable": True, "error": "",
                            "tool": True, "signing": "required",
                            "text": "Message signing enabled and required"}
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.18", ["445"])
    abgleich = [z for z in zeilen if z["check"] == "smb-signing-nmap"]
    fehler += pruefe(len(abgleich) == 1 and abgleich[0]["severity"] == "notice"
                     and "disagree" in abgleich[0]["text"],
                     f"Widerspruch wird notice (war: {abgleich})")
    return fehler


def test_smb_ohne_signierung_ist_hoch():
    fehler = 0
    zaehler = Zaehler(smb={"reachable": True, "signing": "none",
                           "dialect": "2.0.2", "security_mode": 0})
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.11", ["445"])
    fehler += pruefe(zeilen[0]["severity"] == "high",
                     f"without signing = high (was: {zeilen[0]['severity']})")
    fehler += pruefe(zeilen[0]["measured"]["dialect"] == "2.0.2",
                     "der gemessene Dialekt steht dabei")
    return fehler


def test_web_ohne_beanstandung_ist_trotzdem_eine_zeile():
    """Ein leerer Lauf darf nicht wie ein guter aussehen: 'ok' wird mitgeschrieben."""
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.12", ["80"])
    web = [z for z in zeilen if z["check"] == "web"]
    methoden = [z for z in zeilen if z["check"] == "http-methods"]
    fehler += pruefe(len(web) == 1 and web[0]["severity"] == "ok",
                     f"eine Web-Zeile mit 'ok' (war: {zeilen})")
    fehler += pruefe(len(methoden) == 1 and methoden[0]["severity"] == "ok"
                     and methoden[0]["measured"]["methods"] == ["GET", "HEAD", "POST", "OPTIONS"],
                     f"und eine http-methods-Zeile (war: {methoden})")
    fehler += pruefe([a[1] for a in zaehler.http_aufrufe] == [80],
                     "http-methods once on the first open web port")
    return fehler


def test_http_methods_auffaellig_sind_notice():
    fehler = 0
    zaehler = Zaehler()
    zaehler.http_antwort = {"host": "x", "port": 80, "reachable": True, "error": "",
                            "tool": True, "methods": ["GET", "HEAD", "PUT", "DELETE"]}
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.16", ["80", "443"])
    methoden = [z for z in zeilen if z["check"] == "http-methods"]
    fehler += pruefe(len(methoden) == 1 and methoden[0]["severity"] == "notice"
                     and "PUT, DELETE" in methoden[0]["text"],
                     f"risky methods are a notice (war: {methoden})")
    fehler += pruefe(len(zaehler.http_aufrufe) == 1, "only once per host, not per port")
    fehler += pruefe("80" in str([a[1] for a in zaehler.web_aufrufe]), "Port 80 wurde angesehen")
    return fehler


def test_abgelaufenes_zertifikat_wird_gemeldet():
    fehler = 0
    zaehler = Zaehler(web={"host": "x", "port": 443, "erreichbar": True,
                           "tls": {"tage_bis_ablauf": -3, "selbstsigniert": False},
                           "http": {"status": 200, "titel": "T", "hinweise": []}})
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.13", ["443"])
    fehler += pruefe(any("abgelaufen" in z["text"] for z in zeilen),
                     "abgelaufenes Zertifikat steht drin")
    fehler += pruefe(any(z["severity"] == "high" for z in zeilen), "und ist high")
    return fehler


def test_sammle_ueberspringt_tote_hosts():
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    rows = [
        {"IPs": "192.0.2.20", "Alive": "1", "Ports": "445"},
        {"IPs": "192.0.2.21", "Alive": "0", "Ports": "445"},
        {"IPs": "192.0.2.22", "Alive": "1", "Ports": "3306"},
        {"IPs": "", "Alive": "1", "Ports": "445"},
    ]
    ergebnis = checker.sammle(rows, timeout=1)
    fehler += pruefe([a[0] for a in zaehler.smb_aufrufe] == ["192.0.2.20"],
                     f"nur der lebende Host mit 445 (war: {zaehler.smb_aufrufe})")
    fehler += pruefe(ergebnis["hosts_geprueft"] == 1, "ein Host gezaehlt")
    fehler += pruefe(set(ergebnis["zaehlung"]) == {"high", "notice", "ok"},
                     "the count carries all three levels")
    return fehler


def test_ablage_ist_atomar_und_altert():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        pfad = os.path.join(tmp, "checker.json")
        daten = {"stand": "2026-12-05T04:00:00", "hosts_geprueft": 1,
                 "zaehlung": {"high": 0, "notice": 1, "ok": 0}, "befunde": []}
        checker.schreiben(daten, pfad)
        fehler += pruefe(checker.lesen(pfad)["hosts_geprueft"] == 1, "Rundlauf liest zurueck")
        fehler += pruefe(not os.path.exists(pfad + ".neu"), "keine Zwischendatei liegen geblieben")
        fehler += pruefe(checker.lesen(pfad, hoechstens_s=1) is None, "alter Stand wird verworfen")
        fehler += pruefe(checker.lesen(os.path.join(tmp, "gibtsnicht.json")) is None,
                         "fehlende Datei ist None, keine Ausnahme")
    return fehler


def test_bericht_hat_eine_eigene_sektion():
    """Der Prüferstand geht unveraendert in den Bericht - kein zweites Schema."""
    fehler = 0
    zaehler = Zaehler(smb={"reachable": True, "signing": "none",
                           "dialect": "2.0.2", "security_mode": 0})
    mit_ersatz(zaehler)
    ergebnis = checker.sammle([{"IPs": "192.0.2.30", "Alive": "1", "Ports": "445"}],
                              timeout=1)
    befunde = {"gruppen": [], "zaehlung": {}, "checker": ergebnis}
    bericht = report.bericht_bauen(befunde, {"hosts": []})
    text = report.markdown(bericht)
    fehler += pruefe("Prüfungen ohne CVE" in text, "eigene Sektion im Bericht")
    fehler += pruefe("192.0.2.30:445" in text, "Ziel steht drin")
    fehler += pruefe("1 dringend" in text, "die Zaehlung steht im Kopf der Sektion")
    return fehler


def test_gastzugriff_landet_als_eigene_zeile():
    """smbclient's answer becomes a 'guest' row with the measured block."""
    fehler = 0
    zaehler = Zaehler(guest={"tool": True, "guest": True, "shares": ["backup"],
                             "error": ""})
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.15", ["445"])
    gast = [z for z in zeilen if z["check"] == "guest"]
    fehler += pruefe(len(gast) == 1 and gast[0]["severity"] == "notice",
                     f"one guest row as notice (war: {gast})")
    fehler += pruefe(bool(gast) and gast[0]["measured"].get("guest") is True
                     and gast[0]["measured"].get("shares") == ["backup"],
                     "measured carries the verdict and the share names")
    fehler += pruefe([a[0] for a in zaehler.guest_aufrufe] == ["192.0.2.15"],
                     "smbguest was asked for this host")
    return fehler


def test_nur_gmac_ist_notice():
    """Nur AES-128-GMAC und keine Verschlüsselung: CVE-2026-126983 als notice."""
    fehler = 0
    zaehler = Zaehler()
    zaehler.signing_antwort = {"reachable": True, "dialect": "3.1.1",
                               "signing_algorithms": ["AES-128-GMAC"],
                               "encryption_ciphers": [], "error": ""}
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.19", ["445"])
    zeile = [z for z in zeilen if z["check"] == "smb-signing-algorithms"]
    fehler += pruefe(len(zeile) == 1 and zeile[0]["severity"] == "notice"
                     and "CVE-2026-126983" in zeile[0]["text"],
                     f"nur AES-128-GMAC wird notice (war: {zeile})")
    fehler += pruefe(zeile[0]["measured"]["signing_algorithms"] == ["AES-128-GMAC"],
                     "die Algorithmen stehen in measured")
    fehler += pruefe([a[1] for a in zaehler.signing_aufrufe] == [445],
                     "die 3.1.1-Aushandlung laeuft einmal ueber 445")
    fehler += pruefe([a[1] for a in zaehler.channel_aufrufe] == [445],
                     "die Gastsitzung fuer Multichannel wird genau einmal gefragt")
    fehler += pruefe("Multichannel" in zeile[0]["text"]
                     and "not determined" in zeile[0]["text"],
                     "die leere Interface-Liste steht im Urteil")
    return fehler

def test_cmac_ohne_gastsitzung():
    """CMAC neben GMAC: die Multichannel-Frage stellt sich nicht, keine Sitzung."""
    fehler = 0
    zaehler = Zaehler()
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.20", ["445"])
    zeile = [z for z in zeilen if z["check"] == "smb-signing-algorithms"]
    fehler += pruefe(bool(zeile) and zeile[0]["severity"] == "ok",
                     f"CMAC neben GMAC ist ok (war: {zeile})")
    fehler += pruefe(not zaehler.channel_aufrufe,
                     "keine Gastsitzung, wo sie nichts entscheidet")
    return fehler

def test_tls_ciphers_landen_als_eigene_zeile():
    fehler = 0
    zaehler = Zaehler()
    zaehler.tls_antwort = {"host": "x", "port": 443, "reachable": True, "error": "",
                           "tool": True, "least": "C",
                           "protocols": {"TLSv1.0": [{"name": "DES-CBC3-SHA", "strength": "C"}],
                                         "TLSv1.3": [{"name": "TLS_AES_128_GCM_SHA256", "strength": "A"}]}}
    mit_ersatz(zaehler)
    zeilen = checker.pruefe_host("192.0.2.17", ["80", "443", "8443"])
    tls = [z for z in zeilen if z["check"] == "tls-ciphers"]
    fehler += pruefe(len(tls) == 1 and tls[0]["severity"] == "notice"
                     and "TLSv1.0" in tls[0]["text"] and "DES-CBC3-SHA" in tls[0]["text"],
                     f"weak protocol and cipher become a notice (war: {tls})")
    fehler += pruefe([a[1] for a in zaehler.tls_aufrufe] == [443],
                     "ssl-enum-ciphers once on the first open TLS port")
    return fehler


def test_verdrahtung():
    fehler = 0
    with open(os.path.join(WURZEL, "orchestrator.py"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("def maybe_run_pruefer" in text, "der Orchestrator hat einen Pruefer-Takt")
    fehler += pruefe("self.maybe_run_pruefer(current_data)" in text, "und ruft ihn im Lauf auf")
    with open(os.path.join(WURZEL, "findings.py"), encoding="utf-8") as datei:
        fehler += pruefe("checker" in datei.read(), "findings kennt den Pruefer-Stand")
    return fehler


def main():
    print("Prüfer: SMB-Signierung und Web-Oberflächen")
    fehler = 0
    for test in (test_nur_wo_der_port_offen_ist, test_smb_ohne_signierung_ist_hoch,
                 test_web_ohne_beanstandung_ist_trotzdem_eine_zeile,
                 test_abgelaufenes_zertifikat_wird_gemeldet,
                 test_sammle_ueberspringt_tote_hosts,
                 test_ssh_wird_nach_den_algorithmen_gefragt,
                 test_dns_wird_geprueft,
                 test_ablage_ist_atomar_und_altert,
                 test_bericht_hat_eine_eigene_sektion,
                 test_gastzugriff_landet_als_eigene_zeile,
                 test_http_methods_auffaellig_sind_notice,
                 test_smb_abgleich_widerspruch_ist_notice,
                 test_nur_gmac_ist_notice, test_cmac_ohne_gastsitzung,
                 test_tls_ciphers_landen_als_eigene_zeile, test_verdrahtung):
        print(f"\n{test.__name__} - {(test.__doc__ or '').strip()}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
