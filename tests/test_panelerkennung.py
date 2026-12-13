"""Panelerkennung: Bauart messen, Treiber erst dann laden.

Laeuft ohne Testrahmen:  python3 tests/test_panelerkennung.py

Kein Panel im Test, keine GPIO-Pins: gemessen wird die Entscheidungslogik.
Die Messung selbst wird eingesetzt (`messen=`), so wie sie auf dem Geraet
ablaeuft - nur mit einer Zahl statt mit 18 Sekunden Refresh.

Zahlen aus der Messung am 05.12.2026 auf dem Geraet:
    Clear() auf dem dreifarbigen 2,13-Zoll-Panel: 18,03 s
    display():                                   18,04 s
    MISO: alle Lesebefehle liefern 00 00 00 00 - das Panel nennt keine Kennung
"""

import json
import os
import sys
import tempfile
from datetime import datetime, timedelta

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import panelerkennung  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


KANDIDATEN = [
    {"name": "epd2in13_V2", "dreifarbig": False, "breite": 122, "hoehe": 250},
    {"name": "epd2in13_V3", "dreifarbig": False, "breite": 122, "hoehe": 250},
    {"name": "epd2in13_V4", "dreifarbig": False, "breite": 122, "hoehe": 250},
    {"name": "epd2in13b_V4", "dreifarbig": True, "breite": 122, "hoehe": 250},
    {"name": "epd2in7", "dreifarbig": False, "breite": 176, "hoehe": 264},
]


def test_klasse_aus_dauer():
    fehler = 0
    fehler += pruefe(panelerkennung.klasse_aus_dauer(18.03) is True,
                     "18 s heisst dreifarbig")
    fehler += pruefe(panelerkennung.klasse_aus_dauer(2.1) is False,
                     "2 s heisst einflaechig")
    fehler += pruefe(panelerkennung.klasse_aus_dauer(None) is None,
                     "ohne Messung keine Aussage")
    return fehler


def test_dreifarbig_ist_eindeutig():
    fehler = 0
    treiber, quelle, grund = panelerkennung.waehle(KANDIDATEN, True, hinweis="epd2in13_V4")
    fehler += pruefe(treiber == "epd2in13b_V4", f"der einzige dreifarbige wird gewaehlt (war: {treiber})")
    fehler += pruefe(quelle == "messung", f"Quelle ist die Messung, nicht die Konfig (war: {quelle})")
    return fehler


def test_falscher_hinweis_wird_ignoriert():
    """Genau der Fall vom 05.12.2026: Config sagt einflaechig, Panel ist dreifarbig."""
    fehler = 0
    treiber, _, _ = panelerkennung.waehle(KANDIDATEN, True, hinweis="epd2in13_V4")
    fehler += pruefe(treiber == "epd2in13b_V4",
                     f"die Konfiguration ueberstimmt die Messung nicht (war: {treiber})")
    return fehler


def test_einflaechig_bleibt_mehrdeutig_ohne_bestaetigung():
    fehler = 0
    treiber, quelle, grund = panelerkennung.waehle(KANDIDATEN, False, hinweis=None)
    fehler += pruefe(treiber is None, "ohne Bestaetigung wird kein Treiber gewaehlt")
    fehler += pruefe(quelle == "unklar", "und das heisst unklar")
    fehler += pruefe("4 Treiber passen" in grund or "passen" in grund, f"Grund nennt die Mehrdeutigkeit ({grund[:60]})")

    treiber, quelle, _ = panelerkennung.waehle(KANDIDATEN, False, hinweis="epd2in7")
    fehler += pruefe(treiber == "epd2in7" and quelle == "messung+hinweis",
                     "mit passendem Hinweis wird bestaetigt")
    return fehler


def test_kein_kandidat_passt():
    fehler = 0
    ohne_drei = [k for k in KANDIDATEN if not k["dreifarbig"]]
    treiber, quelle, grund = panelerkennung.waehle(ohne_drei, True, hinweis="epd2in13_V4")
    fehler += pruefe(treiber is None and quelle == "unklar",
                     "dreifarbig gemessen, keiner passt: kein Treiber")
    fehler += pruefe("Kein Treiber" in grund, f"Grund sagt es ({grund[:60]})")
    return fehler


def test_erkennung_misst_und_merkt_sich():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        ablage = os.path.join(tmp, "panel.json")
        bericht = panelerkennung.erkenne(
            hinweis="epd2in13_V4", verzeichnis=tmp, messen=lambda: 18.03,
            ablage=ablage, jetzt=datetime(2026, 12, 5, 13, 0))
        # verzeichnis=tmp: keine Treiber dort -> Kandidatenliste leer
        fehler += pruefe(bericht["treiber"] is None, "ohne Treiber im Baum kein Treffer")
        fehler += pruefe(bericht["dauer_s"] == 18.03, "die Messung steht im Bericht")
        fehler += pruefe(bericht["dreifarbig"] is True, "Bauart ist dreifarbig")

    # Mit dem echten Baum: Kandidaten werden gefunden und der dreifarbige gewaehlt
    with tempfile.TemporaryDirectory() as tmp:
        ablage = os.path.join(tmp, "panel.json")
        bericht = panelerkennung.erkenne(hinweis="epd2in13_V4", messen=lambda: 18.03,
                                        ablage=ablage, jetzt=datetime(2026, 12, 5, 13, 0),
                                        kandidatenliste=KANDIDATEN)
        fehler += pruefe(bericht["treiber"] == "epd2in13b_V4",
                         f"dreifarbig -> b_V4 (war: {bericht['treiber']})")
        fehler += pruefe(os.path.exists(ablage), "Erkennung wird gespeichert")
        gespeichert = json.load(open(ablage))
        fehler += pruefe("epd2in13b_V4" in gespeichert["kandidaten"],
                         "die Kandidatenliste steht drin")

        # Zweiter Lauf: aus der Ablage, ohne neue Messung
        aufrufe = []
        bericht2 = panelerkennung.erkenne(
            hinweis=None, messen=lambda: aufrufe.append(1) or 2.0,
            ablage=ablage, jetzt=datetime(2026, 12, 5, 14, 0))
        fehler += pruefe(not aufrufe, "zweiter Lauf misst nicht erneut")
        fehler += pruefe(bericht2["quelle"] == "gespeichert", "sondern liest die Ablage")

        # Nach Ablauf der Haltbarkeit wird wieder gemessen
        aufrufe.clear()
        panelerkennung.erkenne(hinweis=None, messen=lambda: aufrufe.append(1) or 18.0,
                               ablage=ablage,
                               jetzt=datetime(2026, 12, 5, 13, 0) + timedelta(days=31))
        fehler += pruefe(bool(aufrufe), "nach 30 Tagen wird neu gemessen")
    return fehler


def test_messung_scheitert_ohne_ausnahme():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        def kaputt():
            raise OSError("SPI nicht da")
        bericht = panelerkennung.erkenne(messen=kaputt,
                                        ablage=os.path.join(tmp, "p.json"))
        fehler += pruefe(bericht["treiber"] is None, "keine Ausnahme, kein Treiber")
        fehler += pruefe("Messung nicht moeglich" in bericht["grund"]
                         or "Messung nicht" in bericht["grund"],
                         f"Grund nennt die Messung ({bericht['grund'][:50]})")

        bericht = panelerkennung.erkenne(messen=lambda: None,
                                        ablage=os.path.join(tmp, "q.json"))
        fehler += pruefe("ohne Ergebnis" in bericht["grund"], "leere Messung wird benannt")
    return fehler


def test_verdrahtung():
    fehler = 0
    with open(os.path.join(WURZEL, "shared.py"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("panelerkennung.erkenne(" in text, "shared.py erkennt vor dem Laden")
    fehler += pruefe("OhnePanel(" in text, "ohne Erkennung wird kein Treiber geladen")
    with open(os.path.join(WURZEL, "epd_helper.py"), encoding="utf-8") as datei:
        fehler += pruefe("class OhnePanel" in datei.read(), "OhnePanel existiert")
    return fehler


def main():
    print("Panelerkennung: messen statt glauben")
    fehler = 0
    for test in (test_klasse_aus_dauer, test_dreifarbig_ist_eindeutig,
                 test_falscher_hinweis_wird_ignoriert,
                 test_einflaechig_bleibt_mehrdeutig_ohne_bestaetigung,
                 test_kein_kandidat_passt, test_erkennung_misst_und_merkt_sich,
                 test_messung_scheitert_ohne_ausnahme, test_verdrahtung):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
