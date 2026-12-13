"""dnscheck: was ein Namensdienst über sich verrät - und was nicht.

Laeuft ohne Testrahmen:  python3 tests/test_dnscheck.py

Der Test stellt einen eigenen DNS-Dienst auf UDP hin (wie test_webcheck einen
TLS-Dienst) und lässt pruefe() dagegen laufen. Geprüft wird das Urteil, nicht
die Rechnung: "antwortet" darf nicht zu "offen" werden, "keine Antwort" nicht
zu "validiert".
"""

import os
import socket
import struct
import sys
import threading
import time

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import dnscheck  # noqa: E402

A, TXT = 1, 16


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def _name(daten, stelle=12):
    teile = []
    while stelle < len(daten) and daten[stelle]:
        laenge = daten[stelle]
        teile.append(daten[stelle + 1:stelle + 1 + laenge].decode('ascii', 'replace'))
        stelle += 1 + laenge
    return '.'.join(teile), stelle + 1


def _antwort(anfrage, rcode=0, a=(), txt=(), ra=True, ad=False, kennung=None):
    qname, ende = _name(anfrage)
    qtyp, _qklasse = struct.unpack_from('>HH', anfrage, ende)
    frage = anfrage[12:ende + 4]

    flags = 0x8000 | (0x0080 if ra else 0) | (0x0020 if ad else 0) | (rcode & 0xF)
    antworten = b''
    for adresse in a:
        antworten += (b'\xc0\x0c' + struct.pack('>HHIH', A, 1, 60, 4)
                      + socket.inet_aton(adresse))
    for text in txt:
        roh = text.encode('utf-8')
        rdata = bytes([len(roh)]) + roh
        antworten += (b'\xc0\x0c' + struct.pack('>HHIH', TXT, 3, 60, len(rdata)) + rdata)

    kennung = struct.unpack_from('>H', anfrage, 0)[0] if kennung is None else kennung
    kopf = struct.pack('>HHHHHH', kennung, flags, 1, len(a) + len(txt), 0, 0)
    return kopf + frage + antworten, qname, qtyp


class Dienst:
    """Ein DNS-Dienst auf einem freien UDP-Port, der nach `regel` antwortet."""

    def __init__(self, regel):
        self.regel = regel
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.fertig = threading.Event()
        self.faden = threading.Thread(target=self._lauf, daemon=True)
        self.faden.start()

    def _lauf(self):
        self.sock.settimeout(0.2)
        while not self.fertig.is_set():
            try:
                daten, absender = self.sock.recvfrom(4096)
            except (socket.timeout, TimeoutError, OSError):
                continue
            antwort = self.regel(daten)
            if antwort:
                try:
                    self.sock.sendto(antwort, absender)
                except OSError:
                    pass

    def stop(self):
        self.fertig.set()
        self.faden.join(1)
        self.sock.close()


def _qtyp(anfrage):
    """Der Fragetyp steht hinter dem Namen."""
    _qname, ende = _name(anfrage)
    return struct.unpack_from('>HH', anfrage, ende)[0]


def _regel_offen_ohne_dnssec(anfrage):
    """Antwortet auf alles, gibt dnssec-failed.org mit Adresse heraus."""
    qname, _ende = _name(anfrage)
    qtyp = _qtyp(anfrage)
    if qname in dnscheck.DNSSEC_PROBEN:
        return _antwort(anfrage, rcode=0, a=['199.43.135.53'])[0]
    if qname == dnscheck.REBIND_PRIVAT:
        return _antwort(anfrage, rcode=0, a=['10.0.0.1'])[0]
    if qname == dnscheck.REBIND_LOOPBACK:
        return _antwort(anfrage, rcode=0, a=['127.0.0.1'])[0]
    if qtyp == TXT:
        return _antwort(anfrage, rcode=0, txt=['9.11.3-1-Debian'])[0]
    return _antwort(anfrage, rcode=0, a=['93.184.216.34'])[0]


def _regel_rebind(**frei):
    """Ein Resolver, der Rebind-Proben je nach Angabe herausgibt oder filtert.

    `frei` nennt die Bereiche, die durchgelassen werden (privat, loopback,
    linklocal). Alles andere wird gefiltert.
    """
    def regel(anfrage):
        qname, _ende = _name(anfrage)
        if qname in dnscheck.DNSSEC_PROBEN:
            return _antwort(anfrage, rcode=2)[0]
        for name, art, _text in dnscheck.REBIND_PROBEN:
            if qname == name:
                if art in frei:
                    return _antwort(anfrage, rcode=0, a=['10.0.0.1'])[0]
                return _antwort(anfrage, rcode=0)[0]
        return _antwort(anfrage, rcode=0, a=['93.184.216.34'])[0]
    return regel


def _regel_validierend(anfrage):
    """SERVFAIL für den kaputten Namen, Antwort für den Kontrollnamen."""
    qname, _ende = _name(anfrage)
    if qname in dnscheck.DNSSEC_PROBEN:
        return _antwort(anfrage, rcode=2)[0]
    return _antwort(anfrage, rcode=0, a=['93.184.216.34'])[0]


def _regel_leer(anfrage):
    """Antwortet, aber ohne Daten - wie eine Sperrliste."""
    return _antwort(anfrage, rcode=0)[0]


def _regel_falsche_kennung(anfrage):
    return _antwort(anfrage, rcode=0, a=['93.184.216.34'], kennung=0x1234)[0]


def test_offen_ohne_dnssec():
    """Ein Resolver, der für jeden nachschlägt und nichts prüft."""
    fehler = 0
    dienst = Dienst(_regel_offen_ohne_dnssec)
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(ergebnis['erreichbar'], "Resolver antwortet")
    fehler += pruefe(ergebnis['rekursion'] == 'offen', f"Rekursion erkannt: {ergebnis['rekursion']}")
    fehler += pruefe(ergebnis['dnssec'] == 'nicht', f"fehlende DNSSEC-Prüfung erkannt: {ergebnis['dnssec']}")
    fehler += pruefe(ergebnis['version'] == '9.11.3-1-Debian', f"Version gelesen: {ergebnis['version']}")
    zeilen = dnscheck.befunde(ergebnis)
    fehler += pruefe(any('DNSSEC' in z['text'] for z in zeilen),
                     "ein Befund nennt DNSSEC")
    fehler += pruefe(all(z['schwere'] == 'hinweis' for z in zeilen),
                     "keine der Zeilen schreit 'hoch'")
    return fehler


def test_validierend():
    """SERVFAIL auf den kaputten Namen heisst: es wird geprüft."""
    fehler = 0
    dienst = Dienst(_regel_validierend)
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(ergebnis['dnssec'] == 'validiert', f"Validierung erkannt: {ergebnis['dnssec']}")
    fehler += pruefe(any(z['schwere'] == 'ok' and 'DNSSEC' in z['text']
                         for z in dnscheck.befunde(ergebnis)),
                     "ein 'ok' nennt die Validierung")
    return fehler


def test_leere_antwort_ist_keine_aussage():
    """NOERROR ohne Daten darf nicht zu 'offen' und nicht zu 'validiert' werden."""
    fehler = 0
    dienst = Dienst(_regel_leer)
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(ergebnis['erreichbar'], "Resolver antwortet")
    fehler += pruefe(ergebnis['rekursion'] == 'unbekannt', f"Rekursion bleibt unbekannt: {ergebnis['rekursion']}")
    fehler += pruefe(ergebnis['dnssec'] == 'unbekannt', f"DNSSEC bleibt unbekannt: {ergebnis['dnssec']}")
    return fehler


def test_falsche_kennung_wird_verworfen():
    """Ein fremdes Paket ist keine Antwort."""
    fehler = 0
    dienst = Dienst(_regel_falsche_kennung)
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=1)
    finally:
        dienst.stop()
    fehler += pruefe(not ergebnis['erreichbar'], "Antwort mit fremder Kennung zählt nicht")
    fehler += pruefe(all(z['schwere'] != 'ok' for z in dnscheck.befunde(ergebnis)),
                     "und es gibt dazu kein 'ok'")
    return fehler


def test_taube_gegend():
    """Niemand da: keine Aussage, kein Absturz."""
    fehler = 0
    leer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    leer.bind(('127.0.0.1', 0))
    port = leer.getsockname()[1]
    leer.close()
    beginn = time.time()
    ergebnis = dnscheck.pruefe('127.0.0.1', port, timeout=1)
    fehler += pruefe(not ergebnis['erreichbar'], "kein Resolver erkannt")
    zeilen = dnscheck.befunde(ergebnis)
    fehler += pruefe(len(zeilen) == 1 and 'geprüft wurde nichts' in zeilen[0]['text'],
                     "eine Zeile sagt, dass nichts gemessen wurde")
    fehler += pruefe(all(z['schwere'] != 'ok' for z in zeilen),
                     "und keine Zeile behauptet 'ok'")
    fehler += pruefe(time.time() - beginn < 5, "bricht nach der Zeitüberschreitung ab")
    return fehler


def test_rebind_loopback_ist_offen():
    """Private Bereiche gefiltert, 127.0.0.1 aber nicht - das ist der Pi-hole-Fall."""
    fehler = 0
    dienst = Dienst(_regel_rebind(loopback=True))
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(ergebnis['rebind'].get('privat') == 'gefiltert',
                     f"10/8 wird gefiltert: {ergebnis['rebind'].get('privat')}")
    fehler += pruefe(ergebnis['rebind'].get('loopback') == 'herausgegeben',
                     f"127.0.0.1 wird herausgegeben: {ergebnis['rebind'].get('loopback')}")
    zeilen = dnscheck.befunde(ergebnis)
    offen_zeile = [z for z in zeilen if 'heraus' in z['text']]
    fehler += pruefe(bool(offen_zeile) and '127/8' in offen_zeile[0]['text'],
                     "der Befund nennt den offenen Bereich")
    fehler += pruefe(bool(offen_zeile) and 'Gefiltert werden' in offen_zeile[0]['text']
                     and '10/8' in offen_zeile[0]['text'],
                     "und den gefilterten daneben")
    return fehler


def test_rebind_gefiltert_ist_ok():
    """Beide Proben gefiltert: das ist eine Aussage, und sie ist gut."""
    fehler = 0
    dienst = Dienst(_regel_rebind())
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(all(v == 'gefiltert' for v in ergebnis['rebind'].values())
                     and len(ergebnis['rebind']) == 3,
                     f"alle drei Bereiche gefiltert: {ergebnis['rebind']}")
    zeilen = dnscheck.befunde(ergebnis)
    fehler += pruefe(any(z['schwere'] == 'ok' and 'Rebindingschutz' in z['text'] for z in zeilen),
                     "ein 'ok' nennt den Rebindingschutz")
    return fehler


def test_widerspruch_ist_kein_urteil():
    """Eine Probe abgelehnt, die andere beantwortet: das ist keine Aussage."""
    fehler = 0

    def regel(anfrage):
        qname, _ende = _name(anfrage)
        if qname == dnscheck.DNSSEC_BRUCH:
            return _antwort(anfrage, rcode=2)[0]
        if qname == dnscheck.DNSSEC_BRUCH_2:
            return _antwort(anfrage, rcode=0, a=['195.201.14.36'])[0]
        if qname in (dnscheck.REBIND_PRIVAT, dnscheck.REBIND_LOOPBACK):
            return _antwort(anfrage, rcode=0)[0]
        return _antwort(anfrage, rcode=0, a=['93.184.216.34'])[0]

    dienst = Dienst(regel)
    try:
        ergebnis = dnscheck.pruefe('127.0.0.1', dienst.port, timeout=2)
    finally:
        dienst.stop()
    fehler += pruefe(ergebnis['dnssec'] == 'widerspruechlich',
                     f"Widerspruch erkannt: {ergebnis['dnssec']}")
    zeilen = dnscheck.befunde(ergebnis)
    fehler += pruefe(any('widersprechen' in z['text'] for z in zeilen),
                     "der Befund sagt es mit Worten")
    fehler += pruefe(not any(z['schwere'] == 'ok' and 'DNSSEC' in z['text'] for z in zeilen),
                     "und nichts behauptet 'geprüft'")
    return fehler


def main():
    print("=== DNS-Prüfer")
    fehler = 0
    for t in (test_offen_ohne_dnssec, test_validierend,
              test_leere_antwort_ist_keine_aussage,
              test_falsche_kennung_wird_verworfen, test_taube_gegend,
              test_rebind_loopback_ist_offen, test_rebind_gefiltert_ist_ok,
              test_widerspruch_ist_kein_urteil):
        print(f"--- {t.__name__}")
        fehler += t()
    print("=== " + ("alles in Ordnung" if not fehler else f"{fehler} FEHLER"))
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
