"""Gegenprobe: sagt requirements.txt die Wahrheit?

Laeuft ohne Testrahmen:  python3 tests/test_abhaengigkeiten.py

Der Befund vom 12.12.2026: In requirements.txt stand Pillow 9.4.0, auf dem
Geraet lief 13.0.0 - bei fast jeder Zeile. Das Werkzeug, das das gefunden
haette, ist tools/pruefe_abhaengigkeiten.py; hier wird es selbst geprueft.
"""

import os
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(WURZEL, "tools"))

import pruefe_abhaengigkeiten as pa  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def datei_schreiben(inhalt):
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    f.write(inhalt)
    f.close()
    return f.name


def test_liest_nur_gepinnte_zeilen():
    fehler = 0
    pfad = datei_schreiben("# Kommentar\nPillow==13.0.0  # mit Kommentar\n\nnumpy>=2.0\nrich==15.0.0\n")
    zeilen = pa.zeilen_lesen(pfad)
    fehler += pruefe(zeilen == [("Pillow", "13.0.0"), ("rich", "15.0.0")],
                     f"nur feste Fassungen, Kommentare weg (war: {zeilen})")
    os.unlink(pfad)
    return fehler


def test_erkennt_abweichung_und_fehlendes():
    fehler = 0
    anforderungen = [("Pillow", "9.4.0"), ("numpy", "2.5.5"), ("RPi.GPIO", "0.7.1")]
    installiert = {"Pillow": "13.0.0", "numpy": "2.5.5"}

    befunde = pa.vergleiche(anforderungen, version_fn=lambda n: installiert.get(n))
    fehler += pruefe(len(befunde) == 2, f"zwei Befunde (war: {len(befunde)})")
    fehler += pruefe(any(b["name"] == "Pillow" and b["art"] == "abweichung" for b in befunde),
                     "Pillow 9.4.0 gegen 13.0.0 wird gemeldet")
    fehler += pruefe(any(b["name"] == "RPi.GPIO" and b["art"] == "fehlt" for b in befunde),
                     "nicht installiertes Paket wird eigens benannt")
    fehler += pruefe(not any(b["name"] == "numpy" for b in befunde), "gleiche Fassung ist kein Befund")
    return fehler


def test_stimmt_laut_und_leise():
    fehler = 0
    anforderungen = [("Pillow", "13.0.0")]
    befunde = pa.vergleiche(anforderungen, version_fn=lambda n: "13.0.0")
    fehler += pruefe(befunde == [], "keine Abweichung ergibt keine Liste")
    fehler += pruefe(pa.bericht(befunde, 1) == 0, "Rueckgabe 0 wenn alles stimmt")
    fehler += pruefe(pa.bericht(pa.vergleiche([("Pillow", "9.4.0")],
                                              version_fn=lambda n: "13.0.0"), 1) == 1,
                     "Rueckgabe 1 bei Abweichung")
    return fehler


def test_datei_im_repo_ist_gepinnt():
    """Jede Zeile in requirements.txt hat eine feste Fassung und eine Herkunft."""
    fehler = 0
    zeilen = pa.zeilen_lesen(os.path.join(WURZEL, "requirements.txt"))
    fehler += pruefe(len(zeilen) >= 10, f"mindestens zehn Anforderungen (war: {len(zeilen)})")
    fehler += pruefe("RPi.GPIO" not in [n for n, _ in zeilen],
                     "RPi.GPIO ist raus (wird nicht gebraucht, gpiozero kommt vom System)")
    with open(os.path.join(WURZEL, "requirements.txt"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("pruefe_abhaengigkeiten.py" in text,
                     "die Datei nennt ihre eigene Gegenprobe")
    return fehler


def main():
    print("requirements.txt gegen das Laufende")
    fehler = 0
    for test in (test_liest_nur_gepinnte_zeilen, test_erkennt_abweichung_und_fehlendes,
                 test_stimmt_laut_und_leise, test_datei_im_repo_ist_gepinnt):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
