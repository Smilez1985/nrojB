"""Wie viele Faeden der Portscan gleichzeitig aufmacht.

Laeuft ohne Testrahmen:  python3 tests/test_scanner_faeden.py

Befund 13.12.2026: beim Netzscan sprang die Aufgabenzahl von bjorn.service
alle 3,5 min auf 240-488, beim Start einmal auf 1023 bei einer Grenze von 505
-- dmesg: "fork rejected by pids controller". Ursache: PortScanner.start()
erzeugte einen Faden je Port und wartete erst DANACH im Semaphor. Begrenzt war
also nur das Verbinden, nicht die Zahl der Aufgaben. 41 Ports x 15 Gastgeber
sind 615 Aufgaben auf einen Schlag.

Der Test ruft die echte start()-Methode auf und misst, wie viele Faeden
gleichzeitig leben. Er stubbet nur das Scannen selbst (scan), nicht die
Fadenlogik.
"""

import os
import sys
import threading
import time
import importlib.util
import types

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)


def _attrappe(name, **felder):
    """Ein Modul, das es im Sandkasten nicht gibt (nmap, netifaces, getmac)."""
    modul = types.ModuleType(name)
    for schluessel, wert in felder.items():
        setattr(modul, schluessel, wert)
    sys.modules[name] = modul
    return modul


_attrappe("nmap", PortScanner=object, PortScannerError=Exception)
_attrappe("pandas")        # scanning.py zieht es herein, der Test braucht es nicht
_attrappe("netifaces")
_attrappe("getmac", get_mac_address=lambda *a, **k: None)

_spec = importlib.util.spec_from_file_location(
    "scanning_unter_test", os.path.join(WURZEL, "actions", "scanning.py"))
if _spec is None or _spec.loader is None:      # der Pfad muss stimmen, sonst ist
    raise SystemExit("scanning.py nicht gefunden")   # der Test wertlos
scanning = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scanning)

PORTS = [20, 21, 22, 23, 25, 53, 80, 110, 135, 137, 139, 143, 161, 389, 443, 445,
         512, 513, 514, 587, 636, 993, 995, 1080, 1433, 1521, 2049, 3306, 3389,
         5000, 5001, 5432, 5900, 8080, 8443, 9090, 10000]
GASTGEBER = 15          # so viele lebende Hosts standen am 13.12. im Scan
GRENZE = 200            # Semaphor im Scanner


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class Aussen:
    """Was der PortScanner von NetworkScanner braucht: nur das Semaphor."""

    def __init__(self):
        self.semaphore = threading.Semaphore(GRENZE)


def _scanner(aussen, ports=PORTS):
    return scanning.NetworkScanner.PortScanner(aussen, "192.0.2.1", {}, 1, 2, ports, {})


def _spitze(wie_gescannt, sekunden=3.0):
    """Startet GASTGEBER Scanner gleichzeitig und misst die hoechste Fadenzahl."""
    aussen = Aussen()

    def ein_gastgeber():
        scanner = _scanner(aussen)
        scanner.scan = wie_gescannt
        scanner.start()

    spitze = [threading.active_count()]
    fertig = threading.Event()

    def beobachten():
        while not fertig.is_set():
            spitze[0] = max(spitze[0], threading.active_count())
            time.sleep(0.005)

    wache = threading.Thread(target=beobachten, daemon=True)
    grundlinie = threading.active_count()
    wache.start()
    gaeste = [threading.Thread(target=ein_gastgeber, daemon=True) for _ in range(GASTGEBER)]
    for g in gaeste:
        g.start()
    for g in gaeste:
        g.join(sekunden)
    time.sleep(0.2)
    fertig.set()
    wache.join(1)
    return spitze[0] - grundlinie


def test_fadenzahl_bleibt_begrenzt():
    """Die Zahl gleichzeitig lebender Faeden bleibt beim Semaphor-Wert."""
    fehler = 0
    gesehen = []

    def langsam(port):
        gesehen.append(port)
        time.sleep(0.2)

    spitze = _spitze(langsam)
    erwartet = GRENZE + GASTGEBER + 5      # Semaphor + je ein Gastgeber-Faden + Luft
    fehler += pruefe(spitze <= erwartet,
                     f"Spitze {spitze} Aufgaben (Grenze {erwartet}), nicht {GASTGEBER * (1 + len(PORTS))}")
    fehler += pruefe(len(gesehen) == GASTGEBER * (1 + len(PORTS)),
                     f"alle {GASTGEBER * (1 + len(PORTS))} Ports wurden gescannt ({len(gesehen)})")
    return fehler


def test_freigabe_geht_nicht_verloren():
    """Nach einem Fehler im Scan ist der Platz im Semaphor wieder frei."""
    fehler = 0
    aussen = Aussen()
    scanner = _scanner(aussen, [80, 443])

    def kaputt(port):
        raise RuntimeError("Attrappe")

    scanner.scan = kaputt
    scanner.start()
    for _ in range(20):
        time.sleep(0.05)
        if aussen.semaphore._value == GRENZE:
            break
    fehler += pruefe(aussen.semaphore._value == GRENZE,
                     f"Semaphor nach zwei Fehlern wieder voll ({aussen.semaphore._value}/{GRENZE})")
    return fehler


def test_echter_scan_auf_geschlossene_ports():
    """Der echte scan() laeuft weiter und gibt seinen Platz zurueck."""
    fehler = 0
    aussen = Aussen()
    scanner = scanning.NetworkScanner.PortScanner(
        aussen, "127.0.0.1", {"127.0.0.1": []}, 1, 2, [7, 9], {"127.0.0.1": []})
    scanner.start()
    for _ in range(40):
        time.sleep(0.05)
        if aussen.semaphore._value == GRENZE:
            break
    fehler += pruefe(aussen.semaphore._value == GRENZE,
                     f"Semaphor nach echtem Scan wieder voll ({aussen.semaphore._value}/{GRENZE})")
    return fehler


def main():
    print("=== Faeden des Portscans")
    fehler = 0
    fehler += test_fadenzahl_bleibt_begrenzt()
    fehler += test_freigabe_geht_nicht_verloren()
    fehler += test_echter_scan_auf_geschlossene_ports()
    print("=== " + ("alles in Ordnung" if not fehler else f"{fehler} FEHLER"))
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(main())
