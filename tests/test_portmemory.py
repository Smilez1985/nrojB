"""Der Portstand in netkb: offen, verschwunden, vergessen, wiedergefunden.

Laeuft ohne Testrahmen:  python3 tests/test_portgedaechtnis.py

Hintergrund (Befund 05.12.2026): netkb sammelte Ports mit `set.update` ein und
konnte deshalb nur wachsen. Die FRITZ!Box stand tagelang mit "139;445 offen" da,
obwohl sie beides seit dem 3.12. verweigert -- eine Massnahme war nicht
nachweisbar. Ein zweiter Scan muss dem ersten widersprechen koennen.
"""

import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import portstate  # noqa: E402  (braucht den Pfad oben)


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


TAGE = {"20", "21", "22", "23", "25", "53", "80", "139", "443", "445", "8080"}


def test_verschwindet_und_wird_gemerkt():
    fehler = 0
    stand, weg = portstate.ports_fortschreiben(
        alt={"53", "80", "139", "443", "445"}, neu={"53", "80", "443"},
        geprueft=TAGE, gedaechtnis="", heute="2026-12-05", tage=14)
    fehler += pruefe(stand == "53;80;443", f"Stand ohne die geschlossenen (war: {stand})")
    fehler += pruefe("139@2026-12-05" in weg and "445@2026-12-05" in weg,
                     f"beide mit Datum gemerkt (war: {weg})")
    return fehler


def test_bleibt_gemerkt_und_behaelt_das_datum():
    fehler = 0
    stand, weg = portstate.ports_fortschreiben(
        alt={"53", "80"}, neu={"53"}, geprueft=TAGE,
        gedaechtnis="445@2026-12-03", heute="2026-12-05", tage=14)
    fehler += pruefe("445@2026-12-03" in weg,
                     f"Datum der ersten Fehlmessung bleibt (war: {weg})")
    fehler += pruefe("80@2026-12-05" in weg,
                     f"was heute verschwindet, bekommt heute (war: {weg})")
    fehler += pruefe(stand == "53", f"80 ist aus dem Stand raus (war: {stand})")
    return fehler


def test_wird_vergessen():
    fehler = 0
    _, weg = portstate.ports_fortschreiben(
        alt={"53"}, neu={"53"}, geprueft=TAGE,
        gedaechtnis="445@2026-12-03", heute="2026-12-20", tage=14)
    fehler += pruefe(weg == "", f"nach 17 Tagen vergessen (war: {weg})")

    _, weg = portstate.ports_fortschreiben(
        alt={"53"}, neu={"53"}, geprueft=TAGE,
        gedaechtnis="445@2026-12-03", heute="2026-12-17", tage=14)
    fehler += pruefe(weg == "445@2026-12-03", f"nach 14 Tagen noch da (war: {weg})")
    return fehler


def test_wieder_offen_loescht_das_gedaechtnis():
    fehler = 0
    stand, weg = portstate.ports_fortschreiben(
        alt={"53"}, neu={"53", "445"}, geprueft=TAGE,
        gedaechtnis="445@2026-12-03;8080@2026-12-04", heute="2026-12-05", tage=14)
    fehler += pruefe(stand == "53;445", f"445 steht wieder im Stand (war: {stand})")
    fehler += pruefe("445@" not in weg, f"und ist aus dem Gedaechtnis raus (war: {weg})")
    fehler += pruefe("8080@2026-12-04" in weg, f"der andere bleibt (war: {weg})")
    return fehler


def test_unGeprueftes_bleibt_stehen():
    """Schweigen ist kein Beweis: was nicht angefasst wurde, gilt nicht als zu."""
    fehler = 0
    stand, weg = portstate.ports_fortschreiben(
        alt={"22", "3306", "5900"}, neu={"22"}, geprueft={"20", "22", "80"},
        gedaechtnis="", heute="2026-12-05", tage=14)
    fehler += pruefe(stand == "22;3306;5900", f"unbefragte Ports bleiben (war: {stand})")
    fehler += pruefe(weg == "", f"nichts als verschwunden gemerkt (war: {weg})")
    return fehler


def test_unlesbarer_eintrag_wird_nicht_geraten():
    fehler = 0
    _, weg = portstate.ports_fortschreiben(
        alt=set(), neu=set(), geprueft=TAGE,
        gedaechtnis="445;;kaputt;80@nichtdatum", heute="2026-12-05", tage=14)
    fehler += pruefe(weg == "", f"Müll faellt raus statt zu zaehlen (war: {weg})")
    return fehler


def test_keine_antwort_ist_kein_zu():
    """Der Fall vom 05.12.2026: .86:445 war offen, der Scan bekam keine Antwort.

    Ein Timeout ist keine Aussage. Nur wer mit RST antwortet oder die
    Verbindung annimmt, hat etwas gesagt. Sonst wandert ein ueberlasteter
    Dienst ins Gedaechtnis, obwohl er laeuft.
    """
    fehler = 0
    stand, weg = portstate.ports_fortschreiben(
        alt={"445", "8080"}, neu={"8080"}, geprueft={"8080"},
        gedaechtnis="", heute="2026-12-05", tage=14)
    fehler += pruefe(stand == "445;8080",
                     f"445 bleibt stehen, weil niemand geantwortet hat (war: {stand})")
    fehler += pruefe(weg == "", f"und wandert nicht ins Gedaechtnis (war: {weg})")

    # Gegenstueck: antwortet der Host mit RST, ist 445 wirklich zu.
    stand, weg = portstate.ports_fortschreiben(
        alt={"445", "8080"}, neu={"8080"}, geprueft={"445", "8080"},
        gedaechtnis="", heute="2026-12-05", tage=14)
    fehler += pruefe(stand == "8080" and "445@2026-12-05" in weg,
                     f"mit Antwort ist 445 zu (stand={stand}, weg={weg})")
    return fehler


def test_verdrahtung():
    """Der Scanner muss die Funktion auch benutzen - sonst ist alles oben Theorie."""
    fehler = 0
    with open(os.path.join(WURZEL, "actions", "scanning.py"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("ports_fortschreiben(" in text, "update_netkb ruft ports_fortschreiben")
    fehler += pruefe("['Ports'].update(" not in text, "keine Vereinigung mehr auf Ports")
    fehler += pruefe("except ConnectionRefusedError" in text,
                     "nur ein RST gilt als 'zu', ein Timeout nicht")
    fehler += pruefe("zu_ports" in text and "Geantwortet" in text,
                     "die Antwortmenge je Host wird gefuehrt")
    fehler += pruefe('"Ports_weg"' in text, "Spalte Ports_weg wird geschrieben")

    with open(os.path.join(WURZEL, "shared.py"), encoding="utf-8") as datei:
        shared_text = datei.read()
    fehler += pruefe("NETKB_FESTE_SPALTEN" in shared_text, "Kopfzeilen kennen Ports_weg")
    return fehler


def test_bericht_nennt_das_datum():
    """Im Bericht muss stehen, WANN der Port zuletzt offen war - sonst ist
    "445 ist weg" keine Antwort auf "hat meine Massnahme gewirkt"."""
    fehler = 0
    import report
    verlauf = {"hosts": [{
        "ip": "192.0.2.1", "hostname": "fritz.box", "alive": True,
        "ports": ["53", "80", "443"], "new_ports": [],
        "gone_ports": ["139", "445"],
        "gone_datiert": [{"port": "139", "zuletzt_offen": "2026-12-02T21:44:10"},
                          {"port": "445", "zuletzt_offen": "2026-12-03T20:23:51"}],
    }]}
    bericht = report.bericht_bauen({"gruppen": [], "zaehlung": {}}, verlauf)
    text = report.als_markdown(bericht) if hasattr(report, "als_markdown") else report.markdown(bericht)
    fehler += pruefe("weg (zuletzt offen)" in text, "Spalte traegt das Datum im Namen")
    fehler += pruefe("445 (2026-12-03T20:23:51)" in text,
                     "445 steht mit Datum im Bericht")
    return fehler


def main():
    print("Portstand: offen, verschwunden, vergessen")
    fehler = 0
    for test in (test_verschwindet_und_wird_gemerkt, test_bleibt_gemerkt_und_behaelt_das_datum,
                 test_wird_vergessen, test_wieder_offen_loescht_das_gedaechtnis,
                 test_unGeprueftes_bleibt_stehen, test_unlesbarer_eintrag_wird_nicht_geraten,
                 test_keine_antwort_ist_kein_zu,
                 test_verdrahtung, test_bericht_nennt_das_datum):
        print(f"\n{test.__name__} - {test.__doc__ or ''}".rstrip())
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
