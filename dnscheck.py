"""dnscheck.py - einen Namensdienst fragen, ob er für Fremde arbeitet.

Zwei Fragen, beide ohne Anmeldung, beide mit einer gewoehnlichen DNS-Anfrage:

  1. **Rekursion.** Ein Resolver, der einen Namen beantwortet, den er nicht
     selbst verwaltet, hat für uns nachgeschlagen. Das ist seine Aufgabe im
     Heimnetz - aber nur dort. Ob er es auch von aussen tut, ist von hier aus
     nicht messbar; gemessen wird "antwortet diesem Client", nicht "der ganzen
     Welt".
  2. **DNSSEC-Validierung.** `dnssec-failed.org` ist absichtlich kaputt
     signiert. Ein Resolver, der prueft, antwortet SERVFAIL. Wer die Adresse
     trotzdem herausgibt, prueft nicht - und dann ist jede Antwort im Netz
     faelschbar, ohne dass ein einziges Paket abgefangen werden muss.

Dazu die Version, wenn der Dienst sie auf `version.bind` (Klasse CHAOS)
herausgibt - eine Kleinigkeit, aber sie sagt, was da laeuft.

Kein Paket, kein Werkzeug: der DNS-Kopf ist ein Dutzend Felder. Was hier NICHT
gemessen wird, steht im Design - unter anderem Rebinding-Schutz (dafuer
braeuchte es eine Domain, die uns gehoert) und ob der Resolver von aussen
erreichbar ist.
"""

import os
import socket
import struct

STANDARD_PORT = 53
KONTROLLNAME = "example.com"
DNSSEC_BRUCH = "dnssec-failed.org"
# Zweite Probe: eine einzige reicht nicht. Gemessen am 13.12.2026: die
# FRITZ!Box antwortete auf dnssec-failed.org einmal SERVFAIL und Minuten
# spaeter mit einer Adresse, waehrend sie sigfail.verteiltesysteme.net
# durchliess. Ein einzelner Widerspruch ist kein Urteil - erst wenn beide
# Proben dasselbe sagen, steht es im Befund.
DNSSEC_BRUCH_2 = "sigfail.verteiltesysteme.net"
DNSSEC_PROBEN = (DNSSEC_BRUCH, DNSSEC_BRUCH_2)

# Rebinding: ein oeffentlicher Name, der auf eine private Adresse zeigt. Die
# Zonen nip.io und sslip.io tun genau das - sie uebersetzen die Adresse im
# Namen. Kein fremdes Geraet wird dabei beruehrt, es ist eine gewoehnliche
# Anfrage.
#
# Drei Proben, weil Resolver nach BEREICH filtern, nicht nach "privat":
# gemessen 13.12.2026 filtert die FRITZ!Box nur ihr eigenes Subnetz und
# 127.0.0.1, gibt aber 10/8 und 172.16/12 heraus; das Pi-hole sperrt jedes
# RFC1918-Netz, laesst aber 127.0.0.1 durch (dnsmasq: rebind-localhost-ok).
# Ein Urteil ueber "Rebinding-Schutz" ohne die Bereiche waere geraten.
REBIND_PROBEN = (
    ("10.0.0.1.sslip.io", "privat", "10/8"),
    ("127.0.0.1.nip.io", "loopback", "127/8 (Loopback)"),
    ("169.254.1.1.nip.io", "linklocal", "169.254/16 (Link-Local)"),
)
REBIND_PRIVAT = REBIND_PROBEN[0][0]
REBIND_LOOPBACK = REBIND_PROBEN[1][0]

A = 1
TXT = 16
KLASSE_IN = 1
KLASSE_CHAOS = 3

RCODE_NUTZBAR = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                 4: "NOTIMP", 5: "REFUSED"}


def _name_paket(name):
    """Labels mit Laengenbyte, Punkt am Ende als 0."""
    teile = [t for t in name.strip(".").split(".") if t]
    return b"".join(bytes([len(t)]) + t.encode("ascii") for t in teile) + b"\x00"


def paket(name, qtype=A, qclass=KLASSE_IN, kennung=0):
    """Eine Anfrage mit RD=1 ("bitte nachschlagen")."""
    kopf = struct.pack(">HHHHHH", kennung, 0x0100, 1, 0, 0, 0)
    return kopf + _name_paket(name) + struct.pack(">HH", qtype, qclass)


def _name_ueberspringen(daten, stelle):
    """An einem Namen vorbeigehen - auch an einem Zeiger (0xC0)."""
    while stelle < len(daten):
        laenge = daten[stelle]
        if laenge == 0:
            return stelle + 1
        if laenge & 0xC0 == 0xC0:      # Zeiger: zwei Bytes, danach weiter
            return stelle + 2
        stelle += 1 + laenge
    return stelle


def auswerten(daten):
    """Kopf und Antworten lesen, ohne fremde Bibliothek."""
    ergebnis = {"rcode": None, "rekursion_verfuegbar": None, "geprueft": None,
                "a": [], "txt": [], "fehler": ""}
    if len(daten) < 12:
        ergebnis["fehler"] = "Antwort kuerzer als ein DNS-Kopf"
        return ergebnis
    _kennung, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", daten, 0)
    if not flags & 0x8000:
        ergebnis["fehler"] = "kein Antwortpaket"
        return ergebnis
    ergebnis["rcode"] = RCODE_NUTZBAR.get(flags & 0x000F, f"RCODE {flags & 0x000F}")
    ergebnis["rekursion_verfuegbar"] = bool(flags & 0x0080)
    ergebnis["geprueft"] = bool(flags & 0x0020)     # AD-Bit: vom Resolver validiert

    stelle = 12
    for _ in range(qd):
        stelle = _name_ueberspringen(daten, stelle) + 4
    for _ in range(an):
        if stelle >= len(daten):
            break
        stelle = _name_ueberspringen(daten, stelle)
        if stelle + 10 > len(daten):
            break
        typ, _klasse, _ttl, laenge = struct.unpack_from(">HHIH", daten, stelle)
        stelle += 10
        rdata = daten[stelle:stelle + laenge]
        stelle += laenge
        if typ == A and laenge == 4:
            ergebnis["a"].append(".".join(str(b) for b in rdata))
        elif typ == TXT and rdata:
            text = rdata[1:1 + rdata[0]].decode("utf-8", "replace")
            if text:
                ergebnis["txt"].append(text)
    return ergebnis


def frage(host, name, qtype=A, timeout=4, port=STANDARD_PORT, qclass=KLASSE_IN):
    """Eine Frage, eine Antwort. Nie eine Ausnahme nach aussen."""
    ergebnis = {"name": name, "qtype": qtype, "qclass": qclass, "antwort": False,
                "rcode": None, "rekursion_verfuegbar": None, "geprueft": None,
                "a": [], "txt": [], "fehler": ""}
    kennung = struct.unpack(">H", os.urandom(2))[0]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(paket(name, qtype, qclass, kennung), (host, port))
            roh, _absender = s.recvfrom(4096)
    except (socket.timeout, TimeoutError):
        ergebnis["fehler"] = "Zeitüberschreitung"
        return ergebnis
    except OSError as fehler:
        ergebnis["fehler"] = str(fehler)[:80]
        return ergebnis
    except Exception as fehler:          # noqa: BLE001 - nie abstuerzen
        ergebnis["fehler"] = str(fehler)[:80]
        return ergebnis

    if len(roh) < 2 or struct.unpack_from(">H", roh, 0)[0] != kennung:
        ergebnis["fehler"] = "Kennung der Antwort passt nicht"
        return ergebnis
    ergebnis.update(auswerten(roh))
    ergebnis["antwort"] = not ergebnis["fehler"]
    return ergebnis


def pruefe(host, port=STANDARD_PORT, timeout=4):
    """Einen Resolver befragen. Ergebnis als Dict, nie als Ausnahme."""
    ergebnis = {"host": host, "port": port, "erreichbar": False, "fehler": "",
                "rekursion": "unbekannt", "dnssec": "unbekannt",
                "version": None, "kontrollname": KONTROLLNAME,
                "dnssec_probe": DNSSEC_BRUCH}

    kontrolle = frage(host, KONTROLLNAME, A, timeout, port)
    if not kontrolle["antwort"]:
        ergebnis["fehler"] = kontrolle["fehler"] or "keine Antwort"
        return ergebnis
    ergebnis["erreichbar"] = True

    # Rekursion nur, wenn wirklich eine Adresse zurueckkommt. Ein Resolver, der
    # mit NOERROR und leerer Antwort antwortet (Filter, Sperrliste), hat nicht
    # nachgeschlagen - daraus wird keine Aussage.
    if kontrolle["a"]:
        ergebnis["rekursion"] = "offen" if kontrolle["rekursion_verfuegbar"] else "geschlossen"
    elif kontrolle["rcode"] == "REFUSED":
        ergebnis["rekursion"] = "geschlossen"

    # DNSSEC: beide Proben muessen dasselbe sagen. Widersprechen sie sich oder
    # fehlt eine Antwort, bleibt es "unbekannt" - eine Behauptung aus einem
    # halben Messwert ist genau der Fehler, der hier schon passiert ist.
    urteile = {}
    for probe in DNSSEC_PROBEN:
        antwort = frage(host, probe, A, timeout, port)
        if not antwort["antwort"]:
            urteile[probe] = "unbekannt"
        elif antwort["rcode"] == "SERVFAIL":
            urteile[probe] = "validiert"
        elif antwort["a"]:
            urteile[probe] = "nicht"
        else:
            urteile[probe] = "unbekannt"
    ergebnis["dnssec_proben"] = urteile
    werte = set(urteile.values())
    if werte == {"validiert"}:
        ergebnis["dnssec"] = "validiert"
    elif werte == {"nicht"}:
        ergebnis["dnssec"] = "nicht"
    elif "validiert" in werte and "nicht" in werte:
        ergebnis["dnssec"] = "widerspruechlich"
    # sonst "unbekannt": keine Antwort ist keine Aussage.

    version = frage(host, "version.bind", TXT, timeout, port, qclass=KLASSE_CHAOS)
    if version["antwort"] and version["txt"]:
        ergebnis["version"] = version["txt"][0][:60]

    # Rebinding-Schutz: gibt der Resolver fuer einen oeffentlichen Namen eine
    # private Adresse heraus? Drei Ausgaenge je Probe - herausgegeben,
    # gefiltert (Antwort ohne Daten) und keine Antwort (keine Aussage).
    # Gefiltert zaehlt nur, wenn der Resolver ueberhaupt etwas beantwortet:
    # ein Dienst, der auf alles leer antwortet, filtert nicht, er arbeitet nicht.
    ergebnis["rebind"] = {}
    for name, art, _text in REBIND_PROBEN:
        if not kontrolle["a"]:
            ergebnis["rebind"][art] = "unbekannt"
            continue
        antwort = frage(host, name, A, timeout, port)
        if not antwort["antwort"]:
            ergebnis["rebind"][art] = "unbekannt"
        elif antwort["a"]:
            ergebnis["rebind"][art] = "herausgegeben"
        else:
            ergebnis["rebind"][art] = "gefiltert"
    return ergebnis


def befunde(ergebnis):
    """Was daraus folgt. Leere Liste heisst: nichts gemessen, nichts zu sagen."""
    ergebnis = ergebnis or {}
    if not ergebnis.get("erreichbar"):
        # Der Scan hat 53 offen gesehen, eine gewoehnliche DNS-Anfrage bleibt
        # aber unbeantwortet. Kein Befund waere hier eine Behauptung - also
        # wird gesagt, dass nichts gemessen wurde.
        return [{"pruefung": "dns", "schwere": "hinweis",
                 "text": ("Der Scan hat Port 53 offen gesehen, eine DNS-Anfrage über "
                          "UDP blieb aber ohne Antwort - geprüft wurde nichts. "
                          "Möglich sind ein Dienst nur auf TCP oder ein Filter.")}]

    zeilen = []
    if ergebnis.get("rekursion") == "offen":
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": ("Der Namensdienst schlägt für diesen Client beliebige "
                                "Namen nach. Im Heimnetz ist das seine Aufgabe; ob er es "
                                "auch von außen tut, ist von hier aus nicht messbar - der "
                                "Router muss ihn deshalb für das WAN sperren.")})
    elif ergebnis.get("rekursion") == "geschlossen":
        zeilen.append({"pruefung": "dns", "schwere": "ok",
                       "text": "Der Namensdienst beantwortet keine fremden Namen (keine Rekursion)."})

    if ergebnis.get("dnssec") == "nicht":
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": ("Der Namensdienst prüft keine DNSSEC-Signaturen: beide "
                                "kaputt signierten Probennamen werden beantwortet statt "
                                "abgelehnt. Damit ist jede Antwort im Netz fälschbar, "
                                "ohne dass ein Paket abgefangen werden muss.")})
    elif ergebnis.get("dnssec") == "widerspruechlich":
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": ("Die beiden DNSSEC-Proben widersprechen sich: eine wird "
                                "abgelehnt, die andere beantwortet. Daraus lässt sich "
                                "kein Urteil machen - zweimal messen, Abstand dazwischen.")})
    elif ergebnis.get("dnssec") == "validiert":
        zeilen.append({"pruefung": "dns", "schwere": "ok",
                       "text": "Der Namensdienst prüft DNSSEC und lehnt gefälschte Antworten ab."})

    if ergebnis.get("version"):
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": (f"Der Namensdienst gibt seine Version preis "
                                f"('{ergebnis['version']}') - ein Hinweis für jeden, "
                                f"der nach bekannten Lücken sucht.")})

    rebind = ergebnis.get("rebind") or {}
    auf = [text for _name, art, text in REBIND_PROBEN if rebind.get(art) == "herausgegeben"]
    zu = [text for _name, art, text in REBIND_PROBEN if rebind.get(art) == "gefiltert"]
    offen = [text for _name, art, text in REBIND_PROBEN if rebind.get(art) == "unbekannt"]
    if rebind and not auf and not offen:
        zeilen.append({"pruefung": "dns", "schwere": "ok",
                       "text": ("Der Namensdienst weist öffentliche Namen ab, die auf "
                                "private, Loopback- oder Link-Local-Adressen zeigen "
                                "(Rebindingschutz für alle drei Bereiche).")})
    elif auf:
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": ("Der Namensdienst gibt öffentliche Namen heraus, die auf "
                                "private Adressen zeigen: " + ", ".join(auf) +
                                ". Eine fremde Seite kann damit ihren Namen auf Rechner "
                                "in genau diesen Bereichen zeigen lassen (DNS-Rebinding)." +
                                (" Gefiltert werden: " + ", ".join(zu) + "." if zu else ""))})

    if not zeilen:
        zeilen.append({"pruefung": "dns", "schwere": "hinweis",
                       "text": ("Der Namensdienst antwortet, aber weder Rekursion noch "
                                "DNSSEC liessen sich feststellen - geprüft wurde nichts.")})
    return zeilen
