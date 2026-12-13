"""Taktung: Pause je Versuch und Sperre nach zu vielen Fehlschlägen.

Läuft ohne Testrahmen: python3 tests/test_takt.py
Rückgabewert 0 = alles gut, 1 = Befund.

Der Test benutzt eine nachgebaute Uhr und ein nachgebautes Schlafen, wartet also
nicht wirklich. Er prüft die echte Klasse takt.Takt.
"""

import sys
import os

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

from takt import Takt  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class Uhr:
    def __init__(self):
        self.jetzt = 0.0

    def __call__(self):
        return self.jetzt

    def vor(self, sekunden):
        self.jetzt += sekunden


def bauen(**konfig):
    uhr = Uhr()
    geschlafen = []
    takt = Takt(konfig, schlafen=lambda s: (geschlafen.append(s), uhr.vor(s)), uhr=uhr)
    return takt, geschlafen, uhr


def test_vorgaben():
    print("Vorgaben")
    takt, _, _ = bauen()
    fehler = 0
    fehler += pruefe(takt.threads == 4, "4 Fäden statt fester 40")
    fehler += pruefe(abs(takt.pause - 0.25) < 1e-9, "250 ms Pause je Versuch")
    fehler += pruefe(takt.sperre_nach == 20, "Sperre nach 20 Fehlschlägen")
    return fehler


def test_pause():
    print("Pause je Versuch")
    takt, geschlafen, _ = bauen(takt_pause_ms=100)
    for _ in range(3):
        takt.versuch()
    return pruefe(len(geschlafen) == 3 and abs(sum(geschlafen) - 0.3) < 1e-9,
                  "drei Versuche, dreimal 100 ms")


def test_sperre():
    print("Sperre nach Fehlschlägen")
    takt, geschlafen, _ = bauen(takt_pause_ms=0, takt_sperre_nach=3, takt_sperre_sekunden=60)
    for _ in range(3):
        takt.fehlschlag()
    fehler = pruefe(takt.gesperrt == 1, "Sperre hat gegriffen")

    geschlafen.clear()
    takt.versuch()
    fehler += pruefe(geschlafen and abs(geschlafen[-1] - 60) < 1e-9,
                     "der nächste Versuch wartet die Sperre ab")

    takt.versuch()
    fehler += pruefe(not any(abs(s - 60) < 1e-9 for s in geschlafen[1:]),
                     "nach Ablauf wird nicht erneut gesperrt gewartet")
    return fehler


def test_erfolg_loescht():
    print("Treffer löscht die Zählung")
    takt, _, _ = bauen(takt_pause_ms=0, takt_sperre_nach=2, takt_sperre_sekunden=60)
    takt.fehlschlag()
    takt.erfolg()
    takt.fehlschlag()
    return pruefe(takt.gesperrt == 0, "kein Sperren, weil der Erfolg zurücksetzt")


def test_aus():
    print("Abschaltbar")
    takt, geschlafen, _ = bauen(takt_pause_ms=0, takt_sperre_nach=0, takt_sperre_sekunden=0)
    for _ in range(10):
        takt.versuch()
        takt.fehlschlag()
    fehler = pruefe(takt.gesperrt == 0, "0 Fehlschläge bis Sperre = nie sperren")
    fehler += pruefe(not geschlafen, "keine Pause eingestellt, also kein Schlafen")
    return fehler


def test_unsinnige_werte():
    print("Unbrauchbare Werte fallen auf die Vorgabe zurück")
    takt = Takt({"takt_threads": "viel", "takt_pause_ms": None})
    return pruefe(takt.threads == 4 and abs(takt.pause - 0.25) < 1e-9,
                  "Text statt Zahl wird zur Vorgabe")


def haupt():
    fehler = (test_vorgaben() + test_pause() + test_sperre() +
              test_erfolg_loescht() + test_aus() + test_unsinnige_werte())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
