"""Display: ein 3-Farb-Panel braucht ein Vollbild mit Loeschung.

Laeuft ohne Testrahmen:  python3 tests/test_display.py

Anlass (05.12.2026, Foto des Panels): "IDLE" und "NetworkScanner" lagen
uebereinander, darunter drei Zeilen, von denen jede aus zwei Texten bestand. Der
Code nannte das Partial-Update, das Panel kennt aber keins - seine Wellenform
treibt das alte Bild nur teilweise weg. Ohne Clear() schreibt sich der neue Text
auf den alten.

Geprueft wird die Reihenfolge der Aufrufe am Treiber, nicht das Bild: ein
Testgeraet mit Panel gibt es nicht, und ein nachgerechneter Frame wuerde
niemandem beweisen, dass das Display ihn zeigt.
"""

import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

from PIL import Image  # noqa: E402

import epd_helper  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class FakeEpd:
    """Zeichnet auf, was der Helfer mit dem Treiber macht."""

    def __init__(self):
        self.aufrufe = []

    def init(self, *args):
        self.aufrufe.append(("init",) + tuple(args))
        return 0

    def Clear(self):
        self.aufrufe.append(("Clear",))

    def clear(self):
        self.aufrufe.append(("clear",))

    def display(self, schwarz, rot=None):
        self.aufrufe.append(("display", len(schwarz), len(rot) if rot else 0))

    def displayPartial(self, schwarz):
        self.aufrufe.append(("displayPartial", len(schwarz)))

    def getbuffer(self, bild):
        return bild.tobytes()


class FakeModul:
    DUAL_PLANE = True


def helfer_bauen(dual=True):
    return epd_helper.EPDHelper("fake", epd=FakeEpd(),
                                modul=FakeModul() if dual else None)


def test_vollbild_loescht_und_schreibt_beide_ebenen():
    """Beides noetig: Clear() gegen Reste im Glas, beide Ebenen gegen Reste in
    der roten Ebene. Der Geistertext vom 05.12.2026 hatte zwei Ursachen.
    """
    fehler = 0
    h = helfer_bauen(dual=True)
    schwarz = Image.new('1', (122, 250), 255)
    h.display_full(schwarz)

    namen = [a[0] for a in h.epd.aufrufe]
    fehler += pruefe(namen[:2] == ["init", "Clear"], f"erst init, dann Clear (war: {namen})")
    fehler += pruefe("display" in namen and namen.index("Clear") < namen.index("display"),
                     "Clear kommt vor display")
    # Beide Ebenen, sonst ist die rote Ebene undefiniert.
    anzeige = [a for a in h.epd.aufrufe if a[0] == "display"]
    fehler += pruefe(bool(anzeige) and anzeige[0][1] > 0 and anzeige[0][2] > 0,
                     "beide Ebenen werden geschrieben")
    return fehler


def test_teilbild_loescht_nicht():
    """Ein einflaechiges Panel kann Partial - dort waere Clear Verschwendung."""
    fehler = 0
    h = helfer_bauen(dual=False)
    h.display_partial(Image.new('1', (122, 250), 255))
    namen = [a[0] for a in h.epd.aufrufe]
    fehler += pruefe("Clear" not in namen, f"kein Clear beim Teilbild (war: {namen})")
    fehler += pruefe("displayPartial" in namen, "displayPartial wird benutzt")
    return fehler


def test_display_waehlt_nach_panelart():
    """Die Zeichenschleife muss die richtige Ausgabe waehlen - sonst ist alles
    oben Theorie."""
    fehler = 0
    with open(os.path.join(WURZEL, "display.py"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("if self.epd_helper.dual_plane:\n                    self.epd_helper.display_full" in text,
                     "bei DUAL_PLANE wird display_full benutzt")
    fehler += pruefe("display_partial(image, red_image)" in text,
                     "sonst bleibt display_partial")
    fehler += pruefe("if self.epd_helper.dual_plane:\n                # Nach einem Neustart" in text,
                     "beim Start wird einmal geloescht")
    fehler += pruefe("if not self.epd_helper.dual_plane:\n                    self.epd_helper.init_partial_update()" in text,
                     "kein init_partial_update auf dem 3-Farb-Panel")
    return fehler


def main():
    print("Display: Vollbild mit Loeschung auf 3-Farb-Panels")
    fehler = 0
    for test in (test_vollbild_loescht_und_schreibt_beide_ebenen, test_teilbild_loescht_nicht,
                 test_display_waehlt_nach_panelart):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
