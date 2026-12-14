"""Verdrahtung der Taktung in allen sechs Verbindern.

Läuft ohne Testrahmen: python3 tests/test_takt_verdrahtung.py

Das ist ausdrücklich eine Quelltextprüfung, keine Verhaltensprüfung: sie belegt,
dass jeder Verbinder die Taktung benutzt und nicht mehr auf 40 Fäden
zurückfallen kann. Das Verhalten selbst prüft tests/test_takt.py.
"""

import os
import re
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERBINDER = ["ssh", "smb", "ftp", "rdp", "telnet", "sql"]


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def test_verbinder():
    fehler = 0
    for name in VERBINDER:
        pfad = os.path.join(WURZEL, "actions", f"{name}_connector.py")
        with open(pfad, encoding="utf-8") as datei:
            text = datei.read()

        print(f"{name}_connector.py")
        fehler += pruefe("from cadence import Takt" in text, "  Takt importiert")
        fehler += pruefe("self.cadence = Takt(" in text, "  Takt je Ziel erzeugt")
        fehler += pruefe("range(self.cadence.threads)" in text,
                         "  Fadenzahl aus der Taktung")
        fehler += pruefe(not re.search(r"range\(40\)", text),
                         "  keine festen 40 Fäden mehr")
        fehler += pruefe("self.cadence.versuch()" in text,
                         "  Versuch wird gezählt und getaktet")
        fehler += pruefe("self.cadence.erfolg()" in text and "self.cadence.fehlschlag()" in text,
                         "  Treffer und Fehlschlag werden gemeldet")
        # Warten statt drehen: die alte Schleife fragte queue.empty() ohne Pause
        # ab und hielt einen Kern bei 100 Prozent, solange der Lauf dauerte.
        fehler += pruefe("any(t.is_alive() for t in threads)" in text,
                         "  wartet auf die Faeden statt zu drehen")
        fehler += pruefe("while not self.queue.empty():\n                if self.shared_data" not in text,
                         "  keine Drehschleife mehr")
    return fehler


def haupt():
    fehler = test_verbinder()
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(haupt())
