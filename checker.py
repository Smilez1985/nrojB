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

import dnscheck
import nsecheck
import smbcheck
import webcheck

HIER = os.path.dirname(os.path.abspath(__file__))
ABLAGE = os.path.join(HIER, "data", "state", "checker.json")

SMB_PORT = "445"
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
    ziel = f"{ip}:{ergebnis.get('port')}"
    titel = http.get("titel") or ""

    if not ergebnis.get("erreichbar"):
        return [{"ip": ip, "ziel": ziel, "pruefung": "web", "schwere": "hinweis",
                 "text": f"Dienst antwortet nicht: {ergebnis.get('fehler') or 'ohne Angabe'}",
                 "gemessen": {"titel": titel}}]

    for hinweis in http.get("hinweise") or []:
        zeilen.append({"ip": ip, "ziel": ziel, "pruefung": "web",
                       "schwere": hinweis.get("schwere") or "hinweis",
                       "text": hinweis.get("text") or "",
                       "gemessen": {"feld": hinweis.get("feld"), "titel": titel}})

    # Ein Zertifikat, das abgelaufen oder selbstsigniert ist, ist eine Aussage
    # ueber den Dienst - und der Browser des Nutzers meckert ohnehin.
    if tls.get("selbstsigniert"):
        zeilen.append({"ip": ip, "ziel": ziel, "pruefung": "tls",
                       "schwere": "hinweis",
                       "text": "Zertifikat ist selbstsigniert - der Browser warnt bei jedem Aufruf.",
                       "gemessen": {"titel": titel}})
    tage = tls.get("tage_bis_ablauf")
    if isinstance(tage, int) and tage < 30:
        zeilen.append({"ip": ip, "ziel": ziel, "pruefung": "tls",
                       "schwere": "hinweis" if tage >= 0 else "hoch",
                       "text": ("Zertifikat läuft in %d Tagen ab." % tage if tage >= 0
                                else "Zertifikat ist seit %d Tagen abgelaufen." % abs(tage)),
                       "gemessen": {"titel": titel, "inhaber": tls.get("inhaber")}})

    if not zeilen:
        zeilen.append({"ip": ip, "ziel": ziel, "pruefung": "web", "schwere": "ok",
                       "text": f"Web-Oberfläche '{titel}' ohne Beanstandung: Kopfzeilen vollständig.",
                       "gemessen": {"titel": titel, "status": http.get("status")}})
    return zeilen


def pruefe_host(ip, ports, timeout=4, nur_web=False):
    """Einen Host prüfen. `ports` ist die Menge der offenen Ports als Text."""
    zeilen = []
    offen = {str(p) for p in (ports or [])}

    if not nur_web and SMB_PORT in offen:
        ergebnis = smbcheck.probe(ip, timeout=timeout)
        for zeile in smbcheck.findings(ergebnis):
            zeilen.append({"ip": ip, "ziel": f"{ip}:{SMB_PORT}",
                           "pruefung": zeile["check"], "schwere": zeile["severity"],
                           "text": zeile["text"],
                           "gemessen": {"dialekt": ergebnis.get("dialect"),
                                        "signierung": ergebnis.get("signing"),
                                        "security_mode": ergebnis.get("security_mode")}})

    if not nur_web and DNS_PORT in offen:
        ergebnis = dnscheck.probe(ip, timeout=timeout)
        for zeile in dnscheck.findings(ergebnis):
            zeilen.append({"ip": ip, "ziel": f"{ip}:{DNS_PORT}",
                           "pruefung": zeile["check"], "schwere": zeile["severity"],
                           "text": zeile["text"],
                           "gemessen": {"rekursion": ergebnis.get("rekursion"),
                                        "dnssec": ergebnis.get("dnssec"),
                                        "version": ergebnis.get("version")}})

    if not nur_web and SSH_PORT in offen:
        ergebnis = nsecheck.probe(ip, int(SSH_PORT), timeout=timeout * 20)
        for zeile in nsecheck.findings(ergebnis):
            zeilen.append({"ip": ip, "ziel": f"{ip}:{SSH_PORT}",
                           "pruefung": zeile["check"], "schwere": zeile["severity"],
                           "text": zeile["text"],
                           "gemessen": {"kex": (ergebnis.get("algos") or {}).get("kex_algorithms")}})

    for port in WEB_PORTS:
        if port not in offen:
            continue
        p = _zahl(port)
        if p is None:
            continue
        zeilen.extend(_web_befunde(webcheck.pruefe(ip, p, timeout=timeout), ip))

    return zeilen


def sammle(rows, timeout=4):
    """Alle lebenden Hosts aus netkb-Zeilen prüfen.

    `rows` sind die Zeilen aus der Wissensdatenbank (Dicts mit IPs, Alive,
    Ports). Gibt das fertige Ergebnis-Dokument zurück und schreibt es nicht.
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
            befunde.append({"ip": ip, "ziel": ip, "pruefung": "lauf",
                            "schwere": "hinweis",
                            "text": f"Prüfung abgebrochen: {str(fehler)[:80]}",
                            "gemessen": {}})

    rang = {"high": 0, "notice": 1, "ok": 2}
    befunde.sort(key=lambda b: (rang.get(b.get("schwere"), 3), b.get("ip") or ""))
    zaehlung = {stufe: sum(1 for b in befunde if b.get("schwere") == stufe)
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
