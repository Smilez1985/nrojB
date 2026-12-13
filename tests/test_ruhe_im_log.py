"""Zwei stille Kostentreiber: usb0-Abfrage und sekündliche Logzeile.

Laeuft ohne Testrahmen:  python3 tests/test_ruhe_im_log.py

Befund 13.12.2026 auf dem Geraet:
  3013 ERROR-Zeilen an einem Tag, davon 2965x "ip neigh show dev usb0"
  (Schnittstelle existiert nicht) und der Rest echte Befunde, die darin
  untergingen. Zusaetzlich schrieb der Orchestrator jede Sekunde
  "Next scan in: N seconds" — 2500+ Zeilen, 78 MB Protokoll.

Beides ist kein Anzeigeproblem: jeder usb0-Aufruf ist ein fork, und bei
knapper Aufgaben-Grenze weist der Kernel sie ab ("cgroup: fork rejected by
pids controller") — dann kann HostPool keine Faeden mehr anlegen.
"""

import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def quelle(name):
    with open(os.path.join(WURZEL, name), encoding="utf-8") as datei:
        return datei.read()


def test_usb0_wird_vorher_geprueft():
    fehler = 0
    text = quelle("display.py")
    start = text.index("def is_usb_connected")
    rumpf = text[start:text.index("def run(", start)]
    fehler += pruefe("/sys/class/net/usb0" in rumpf,
                     "is_usb_connected sieht erst nach, ob die Schnittstelle existiert")
    fehler += pruefe(rumpf.index("/sys/class/net/usb0") < rumpf.index("'ip', 'neigh'"),
                     "die Pruefung steht VOR dem Aufruf")
    fehler += pruefe('logger.error(f"Error executing \'ip neigh show dev usb0\'' not in text,
                     "der fehlende usb0 erzeugt keine ERROR-Zeile mehr")
    return fehler


def test_scanmeldung_hoechstens_einmal_je_minute():
    fehler = 0
    text = quelle("orchestrator.py")
    fehler += pruefe("Next scan in: {remaining_time} seconds" not in text,
                     "keine Meldung je Sekunde mehr")
    fehler += pruefe("letzte_meldung != remaining_time // 60" in text,
                     "gemeldet wird nur beim Wechsel der vollen Minute")
    fehler += pruefe(text.count("time.sleep(1)") <= 3,
                     "die Warteschleife bleibt bei einer Sekunde Takt")
    return fehler


def test_messung_ist_belegt():
    """Die Zahlen im Kommentar muessen aus der Messung stammen, nicht geraten."""
    fehler = 0
    text = quelle("display.py") + quelle("orchestrator.py")
    for zahl in ("2965", "3013", "78 MB"):
        fehler += pruefe(zahl in text, f"Messwert {zahl} steht als Beleg dabei")
    return fehler


def main():
    print("Ruhe im Protokoll: usb0 und Scanmeldung")
    fehler = 0
    for test in (test_usb0_wird_vorher_geprueft, test_scanmeldung_hoechstens_einmal_je_minute,
                 test_messung_ist_belegt):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
