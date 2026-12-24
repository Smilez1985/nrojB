"""checker.py - Prüfungen, die keine CVE brauchen: SMB-Signierung, Web-Oberflächen.

webcheck und smbcheck liefern je Ziel ein JSON, aber niemand hat sie
regelmäßig über das Netz laufen lassen; sie standen als Werkzeug da und
schwiegen. Diese Datei ist der Lauf: sie nimmt die Hosts aus der
Wissensdatenbank, prüft nur, wo der Port offen ist, und legt das Ergebnis in
`data/state/checker.json` ab. `findings` und der Bericht lesen von dort.

Zwei Grundsätze, dieselben wie im Bericht:

  * **Nur klopfen, wo etwas läuft.** Geprüft wird ein Dienst, den der Scan
    offen gesehen hat - nicht jede Adresse auf Verdacht.
  * **Ein Ergebnis ohne Befund ist auch ein Ergebnis.** "Signierung verlangt"
    und "keine fehlenden Kopfzeilen" gehören in die Liste, sonst sieht ein
    leerer Lauf wie ein guter aus.
"""

import json
import os
import socket
import time
from datetime import datetime

import discover
import dnscheck
import mqttcheck
import nsecheck
import smbchannel
import smbcheck
import smbguest
import snmpcheck
import webcheck

HIER = os.path.dirname(os.path.abspath(__file__))
ABLAGE = os.path.join(HIER, "data", "state", "checker.json")

SMB_PORT = "445"
# SNMP: read with the default community "public" - the standard first question.
SNMP_PORT = "161"
# MQTT: an anonymous CONNECT and one read of $SYS/broker/version.
MQTT_PORT = "1883"
# Namensdienste: der Port allein sagt nichts, die Antwort schon. Geprueft wird
# nur, wo der Scan 53 offen gesehen hat.
DNS_PORT = "53"
# SSH: was der Dienst aushandelt, sagt nmaps ssh2-enum-algos - ohne Anmeldung.
SSH_PORT = "22"
# Ports, hinter denen eine Web-Oberfläche stecken kann. Nur diese werden
# angesehen; 22, 445 und Konsorten bleiben den jeweiligen Prüfern.
WEB_PORTS = ("80", "443", "8080", "8443", "9090", "10000", "5000", "5001")


def _zahl(text):
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return None


def _web_befunde(ergebnis, ip):
    """Aus einem webcheck-Ergebnis Zeilen machen - je Auffälligkeit eine."""
    zeilen = []
    http = ergebnis.get("http") or {}
    tls = ergebnis.get("tls") or {}
    target = f"{ip}:{ergebnis.get('port')}"
    title = http.get("titel") or ""

    if not ergebnis.get("erreichbar"):
        return [{"ip": ip, "target": target, "check": "web", "severity": "notice",
                 "text": f"Dienst antwortet nicht: {ergebnis.get('fehler') or 'ohne Angabe'}",
                 "measured": {"title": title}}]

    for hinweis in http.get("hinweise") or []:
        # webcheck still speaks German ("hinweis"); the finding says "notice".
        severity = "notice" if hinweis.get("schwere") in (None, "hinweis") else hinweis.get("schwere")
        zeilen.append({"ip": ip, "target": target, "check": "web",
                       "severity": severity,
                       "text": hinweis.get("text") or "",
                       "measured": {"field": hinweis.get("feld"), "title": title}})

    # Ein Zertifikat, das abgelaufen oder selbstsigniert ist, ist eine Aussage
    # ueber den Dienst - und der Browser des Nutzers meckert ohnehin.
    if tls.get("selbstsigniert"):
        zeilen.append({"ip": ip, "target": target, "check": "tls",
                       "severity": "notice",
                       "text": "Zertifikat ist selbstsigniert - der Browser warnt bei jedem Aufruf.",
                       "measured": {"title": title}})
    tage = tls.get("tage_bis_ablauf")
    if isinstance(tage, int) and tage < 30:
        zeilen.append({"ip": ip, "target": target, "check": "tls",
                       "severity": "notice" if tage >= 0 else "high",
                       "text": ("Zertifikat läuft in %d Tagen ab." % tage if tage >= 0
                                else "Zertifikat ist seit %d Tagen abgelaufen." % abs(tage)),
                       "measured": {"title": title, "subject": tls.get("inhaber")}})

    if not zeilen:
        zeilen.append({"ip": ip, "target": target, "check": "web", "severity": "ok",
                       "text": f"Web-Oberfläche '{title}' ohne Beanstandung: Kopfzeilen vollständig.",
                       "measured": {"title": title, "status": http.get("status")}})
    return zeilen


def pruefe_host(ip, ports, timeout=4, nur_web=False):
    """Einen Host prüfen. `ports` ist die Menge der offenen Ports als Text."""
    zeilen = []
    offen = {str(p) for p in (ports or [])}

    if not nur_web and SMB_PORT in offen:
        ergebnis = smbcheck.probe(ip, timeout=timeout)
        for zeile in smbcheck.findings(ergebnis):
            zeilen.append({"ip": ip, "target": f"{ip}:{SMB_PORT}",
                           "check": zeile["check"], "severity": zeile["severity"],
                           "text": zeile["text"],
                           "measured": {"dialect": ergebnis.get("dialect"),
                                        "signing": ergebnis.get("signing"),
                                        "security_mode": ergebnis.get("security_mode"),
                                        "smb1": ergebnis.get("smb1")}})
        if ergebnis.get("reachable"):
            verfahren = smbcheck.probe_signing_capabilities(ip, timeout=timeout)
            # Die Gastsitzung nur, wo die Signierliste sie zur Frage macht:
            # nur AES-128-GMAC - dann entscheidet Multichannel ueber die CVE.
            kanal = None
            if smbcheck.needs_multichannel(verfahren):
                kanal = smbchannel.query(ip, timeout=max(4, timeout))
            for zeile in smbcheck.findings_signing_capabilities(verfahren, kanal):
                zeilen.append({"ip": ip, "target": f"{ip}:{SMB_PORT}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"dialect": verfahren.get("dialect"),
                                            "signing_algorithms": verfahren.get("signing_algorithms"),
                                            "encryption_ciphers": verfahren.get("encryption_ciphers"),
                                            "multichannel": (kanal or {}).get("interfaces"),
                                            "multichannel_error": (kanal or {}).get("error")}})
            quergeprueft = nsecheck.probe_smb2_security(ip, int(SMB_PORT),
                                                       timeout=max(10, timeout * 5))
            for zeile in nsecheck.findings_smb2_security(
                    quergeprueft, ergebnis.get("signing")):
                zeilen.append({"ip": ip, "target": f"{ip}:{SMB_PORT}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"signing": quergeprueft.get("signing"),
                                            "text": quergeprueft.get("text"),
                                            "own": ergebnis.get("signing")}})
            faehigkeiten = nsecheck.probe_smb2_capabilities(ip, int(SMB_PORT),
                                                            timeout=max(10, timeout * 5))
            for zeile in nsecheck.findings_smb2_capabilities(
                    faehigkeiten, ergebnis.get("dialect")):
                zeilen.append({"ip": ip, "target": f"{ip}:{SMB_PORT}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"dialects": sorted((faehigkeiten.get("dialects")
                                                                or {}).keys()),
                                            "own": ergebnis.get("dialect")}})
            gast = smbguest.probe(ip, timeout=max(8, timeout * 2))
            for zeile in smbguest.findings(gast):
                zeilen.append({"ip": ip, "target": f"{ip}:{SMB_PORT}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"guest": gast.get("guest"),
                                            "shares": gast.get("shares"),
                                            "tool": gast.get("tool")}})

    if not nur_web and MQTT_PORT in offen:
        ergebnis = mqttcheck.probe(ip, int(MQTT_PORT), timeout=max(2, timeout // 2))
        for zeile in mqttcheck.findings(ergebnis):
            zeilen.append({"ip": ip, "target": f"{ip}:{MQTT_PORT}",
                           "check": zeile["check"], "severity": zeile["severity"],
                           "text": zeile["text"],
                           "measured": {"anonymous": ergebnis.get("connected"),
                                        "value": ergebnis.get("value") or ""}})

    if not nur_web and SNMP_PORT in offen:
        ergebnis = snmpcheck.probe(ip, int(SNMP_PORT), timeout=max(2, timeout // 2))
        for zeile in snmpcheck.findings(ergebnis):
            zeilen.append({"ip": ip, "target": f"{ip}:{SNMP_PORT}",
                           "check": zeile["check"], "severity": zeile["severity"],
                           "text": zeile["text"],
                           "measured": {"sys_descr": ergebnis.get("sys_descr"),
                                        "sys_name": ergebnis.get("sys_name"),
                                        "tool": ergebnis.get("tool")}})

    if not nur_web and DNS_PORT in offen:
        ergebnis = dnscheck.probe(ip, timeout=timeout)
        for zeile in dnscheck.findings(ergebnis):
            zeilen.append({"ip": ip, "target": f"{ip}:{DNS_PORT}",
                           "check": zeile["check"], "severity": zeile["severity"],
                           "text": zeile["text"],
                           "measured": {"recursion": ergebnis.get("recursion"),
                                        "dnssec": ergebnis.get("dnssec"),
                                        "version": ergebnis.get("version"),
                                        "delv": ergebnis.get("delv")}})

    if not nur_web and SSH_PORT in offen:
        ergebnis = nsecheck.probe(ip, int(SSH_PORT), timeout=timeout * 20)
        for zeile in nsecheck.findings(ergebnis):
            zeilen.append({"ip": ip, "target": f"{ip}:{SSH_PORT}",
                           "check": zeile["check"], "severity": zeile["severity"],
                           "text": zeile["text"],
                           "measured": {"kex": (ergebnis.get("algos") or {}).get("kex_algorithms"),
                                        "auth_methods": ergebnis.get("auth_methods")}})

    http_methods_done = False
    tls_ciphers_done = False
    for port in WEB_PORTS:
        if port not in offen:
            continue
        p = _zahl(port)
        if p is None:
            continue
        zeilen.extend(_web_befunde(webcheck.pruefe(ip, p, timeout=timeout), ip))
        # http-methods once per host, on the first open web port: one nmap run
        # keeps the 30-minute checker interval cheap.
        if not http_methods_done:
            http_methods_done = True
            versuch = nsecheck.probe_http(ip, p, timeout=max(10, timeout * 5))
            for zeile in nsecheck.findings_http(versuch):
                zeilen.append({"ip": ip, "target": f"{ip}:{port}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"methods": versuch.get("methods") or []}})
        # ssl-enum-ciphers once per host, on the first open TLS port.
        if port in nsecheck.TLS_PORTS and not tls_ciphers_done:
            tls_ciphers_done = True
            versuch = nsecheck.probe_tls(ip, p, timeout=max(10, timeout * 5))
            for zeile in nsecheck.findings_tls(versuch):
                zeilen.append({"ip": ip, "target": f"{ip}:{port}",
                               "check": zeile["check"], "severity": zeile["severity"],
                               "text": zeile["text"],
                               "measured": {"protocols": list((versuch.get("protocols") or {}).keys()),
                                            "least": versuch.get("least") or ""}})

    return zeilen


def sammle(rows, timeout=4, discover_scan=False):
    """Alle lebenden Hosts aus netkb-Zeilen prüfen.

    `rows` sind die Zeilen aus der Wissensdatenbank (Dicts mit IPs, Alive,
    Ports). Gibt das fertige Ergebnis-Dokument zurück und schreibt es nicht.
    `discover_scan` asks mDNS and SSDP once for services a port scan never
    sees; the answers become rows of their own (check "mdns"/"ssdp").
    """
    beginn = time.time()
    befunde, gepruefte_hosts = [], 0
    for row in rows or []:
        if str(row.get("Alive")) != "1":
            continue
        ip = (row.get("IPs") or "").split(";")[0].strip()
        if not ip:
            continue
        ports = [p for p in (row.get("Ports") or "").split(";") if p]
        if (SMB_PORT not in ports and DNS_PORT not in ports and SSH_PORT not in ports
                and not any(p in WEB_PORTS for p in ports)):
            continue          # nichts, was diese Prüfer ansehen
        gepruefte_hosts += 1
        try:
            befunde.extend(pruefe_host(ip, ports, timeout=timeout))
        except Exception as fehler:      # noqa: BLE001 - nie den Lauf abbrechen
            befunde.append({"ip": ip, "target": ip, "check": "run",
                            "severity": "notice",
                            "text": f"Prüfung abgebrochen: {str(fehler)[:80]}",
                            "measured": {}})

    if discover_scan:
        try:
            entdeckt = discover.measure()
            for zeile in discover.findings(entdeckt):
                befunde.append({"ip": zeile.get("ip") or "?",
                                "target": zeile.get("target") or "?",
                                "check": zeile.get("check"),
                                "severity": zeile.get("severity") or "notice",
                                "text": zeile.get("text") or "",
                                "measured": zeile.get("measured") or {}})
        except Exception as fehler:      # noqa: BLE001 - nie den Lauf abbrechen
            befunde.append({"ip": "-", "target": "multicast",
                            "check": "discover", "severity": "notice",
                            "text": f"Discovery failed: {str(fehler)[:80]}",
                            "measured": {}})

    rang = {"high": 0, "notice": 1, "ok": 2}
    befunde.sort(key=lambda b: (rang.get(b.get("severity"), 3), b.get("ip") or ""))
    zaehlung = {stufe: sum(1 for b in befunde if b.get("severity") == stufe)
                for stufe in ("high", "notice", "ok")}
    return {
        "stand": datetime.now().isoformat(timespec="seconds"),
        "dauer_s": round(time.time() - beginn, 1),
        "hosts_geprueft": gepruefte_hosts,
        "zaehlung": zaehlung,
        "befunde": befunde,
    }


def schreiben(daten, pfad=None):
    """Atomar ablegen - ein halb geschriebener Stand wäre schlimmer als keiner."""
    pfad = pfad or ABLAGE
    os.makedirs(os.path.dirname(pfad), exist_ok=True)
    seite = pfad + ".neu"
    with open(seite, "w", encoding="utf-8") as datei:
        json.dump(daten, datei, ensure_ascii=False, indent=1)
    os.replace(seite, pfad)
    return pfad


def lesen(pfad=None, hoechstens_s=None):
    """Letzten Stand lesen. Zu alt oder kaputt heißt: None, nicht raten."""
    pfad = pfad or ABLAGE
    try:
        with open(pfad, encoding="utf-8") as datei:
            daten = json.load(datei)
    except Exception:
        return None
    if hoechstens_s is not None:
        try:
            alter = time.time() - datetime.fromisoformat(daten["stand"]).timestamp()
        except Exception:
            return None
        if alter > hoechstens_s:
            return None
    return daten


def host_ports_offen(ip, port, timeout=2):
    """Kleine Hilfe für Tests: ist der Port von hier aus erreichbar?"""
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return True
    except OSError:
        return False
