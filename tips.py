"""tips.py - Der Kurztipp für die Sprechblase auf der Anzeige.

Die Blase zeigt sonst einen zufälligen Spruch. Liegen Befunde vor, soll dort
stehen, was zu tun ist - eine Zeile, die auf 122 Pixel passt.

Wichtig: Diese Datei arbeitet OHNE Netz. Sie liest die Schwachstellen-Dateien des
letzten Laufs und den Empfehlungskatalog und wertet sie offline aus (advisor.py
mit netz=False). Ein NVD-Abruf hier würde die Anzeige blockieren.

Der Tipp wird 15 Minuten zwischengespeichert; die Auswertung läuft im Hintergrund,
damit die Anzeigeschleife nie darauf wartet.
"""

import glob
import os
import threading
import time
from dataclasses import dataclass

import advisor

HIER = os.path.dirname(os.path.abspath(__file__))
TIPP_ALTER = 15 * 60          # Sekunden, bis neu ausgewertet wird
MAX_LAENGE = 58               # Zeichen, mehr passt nicht sinnvoll in die Blase

@dataclass
class Zustand:
    """Was zuletzt gerechnet wurde. Getippt, damit niemand raten muss."""
    tipp: str | None = None
    zeit: float = 0.0
    laeuft: bool = False


_gesperrt = threading.Lock()
_stand = Zustand()


def _kurz(produkt, aktion, kurzform=None):
    """Eine Zeile, die in die Blase passt.

    Passt die lange Handlung nicht, gilt die Kurzfassung aus dem Katalog - sonst
    wird mitten im Wort abgeschnitten ("smbd auf m…").
    """
    name = (produkt or "").replace("_pihole", "").replace("_", " ")
    if not aktion:
        return kurzform
    lang = f"{name}: {aktion}" if name else aktion
    if len(lang) <= MAX_LAENGE:
        return lang
    if kurzform:
        return kurzform
    return lang[: MAX_LAENGE - 1].rstrip() + "…"


def _auswerten(verzeichnis, katalog):
    """Schwersten Befund suchen und seine Handlung zurückgeben."""
    beste = None
    for datei in sorted(glob.glob(os.path.join(verzeichnis, "*_vuln_scan.txt"))):
        try:
            befunde = advisor.beurteile(datei, katalog, netz=False)
        except Exception:
            continue
        for befund in befunde:
            if befund.stufe == "verworfen":
                continue
            if beste is None or befund.wert() > beste.wert():
                beste = befund
    if beste is None:
        return None
    rat = advisor.empfehlung(beste.produkt, katalog)
    eintrag = (katalog.get("products", {}) or {}).get(beste.produkt or "", {}) or {}
    return _kurz(beste.produkt, (rat or {}).get("action"), eintrag.get("short"))


def _neu_berechnen(verzeichnis, katalog):
    try:
        tipp = _auswerten(verzeichnis, katalog)
    except Exception as exc:
        import sys
        print(f"tips: Auswertung fehlgeschlagen: {exc}", file=sys.stderr)
        tipp = None
    with _gesperrt:
        _stand.tipp = tipp
        _stand.zeit = time.time()
        _stand.laeuft = False


def hole(verzeichnis=None, katalog=None):
    """Aktuellen Kurztipp liefern. Blockiert nie: rechnet im Hintergrund."""
    verzeichnis = verzeichnis or os.path.join(HIER, "data", "output", "vulnerabilities")
    if katalog is None:
        try:
            katalog = advisor.lade_katalog()
        except Exception:
            return None

    with _gesperrt:
        frisch = time.time() - _stand.zeit < TIPP_ALTER
        if frisch or _stand.laeuft:
            return _stand.tipp
        _stand.laeuft = True

    threading.Thread(target=_neu_berechnen, args=(verzeichnis, katalog), daemon=True).start()
    return _stand.tipp


if __name__ == "__main__":
    print(hole())
