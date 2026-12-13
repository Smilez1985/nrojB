"""pruefe_abhaengigkeiten.py - Stimmt requirements.txt mit dem Laufenden?

Der Befund vom 12.12.2026: In `requirements.txt` stand `Pillow==9.4.0` (Stand
November 2022), auf dem Gerät lief `Pillow 13.0.0`. Fast jede Zeile war
veraltet; wer nach der Datei installierte, bekam ein anderes Programm als das
getestete. Gemerkt hat es niemand, weil niemand die Datei gegen das laufende
System hielt - und weil Dependabot seine Meldungen in einen Zweig schrieb, den
es hier nicht gab.

Dieses Werkzeug ist die fehlende Gegenprobe: es vergleicht jede Zeile aus
`requirements.txt` mit der installierten Fassung und nennt jede Abweichung.
Es prüft **nicht**, ob die Versionen gut sind - nur, ob die Datei die Wahrheit
sagt.

Aufruf (auf dem Gerät, im venv des Dienstes):
    venv/bin/python tools/pruefe_abhaengigkeiten.py
    venv/bin/python tools/pruefe_abhaengigkeiten.py --datei /pfad/requirements.txt

Rückgabe: 0 = alles stimmt, 1 = Abweichung, 2 = Datei nicht lesbar.
"""

import argparse
import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STANDARD = os.path.join(WURZEL, "requirements.txt")


def zeilen_lesen(pfad):
    """Anforderungen als (name, soll_version) lesen. Kommentare und Leerzeilen
    fallen raus; ohne `==` gibt es keine Soll-Fassung und damit nichts zu prüfen."""
    anforderungen = []
    with open(pfad, encoding="utf-8") as datei:
        for zeile in datei:
            zeile = zeile.split("#", 1)[0].strip()
            if not zeile or "==" not in zeile:
                continue
            name, _, soll = zeile.partition("==")
            anforderungen.append((name.strip(), soll.strip()))
    return anforderungen


def vergleiche(anforderungen, version_fn=None):
    """Jede Anforderung gegen die installierte Fassung halten.

    Rückgabe: Liste von Befunden als dict mit name, soll, ist, art.
    `art` ist "fehlt" (nicht installiert) oder "abweichung".
    """
    if version_fn is None:
        from importlib.metadata import PackageNotFoundError, version as _version

        def version_fn(name):
            try:
                return _version(name)
            except PackageNotFoundError:
                return None

    befunde = []
    for name, soll in anforderungen:
        ist = version_fn(name)
        if ist is None:
            befunde.append({"name": name, "soll": soll, "ist": None, "art": "fehlt"})
        elif ist != soll:
            befunde.append({"name": name, "soll": soll, "ist": ist, "art": "abweichung"})
    return befunde


def bericht(befunde, anzahl):
    if not befunde:
        print(f"requirements.txt deckt sich mit dem Laufenden ({anzahl} Pakete).")
        return 0
    print(f"requirements.txt weicht ab ({len(befunde)} von {anzahl} Paketen):")
    for befund in befunde:
        if befund["art"] == "fehlt":
            print(f"  {befund['name']:14} steht in der Datei ({befund['soll']}), ist NICHT installiert")
        else:
            print(f"  {befund['name']:14} Datei sagt {befund['soll']:10} installiert ist {befund['ist']}")
    print("\nEntweder die Datei auf den Ist-Stand ziehen oder die Pakete danach"
          " installieren - beides muss belegt sein, nicht geraten.")
    return 1


def main(argv=None):
    wahl = argparse.ArgumentParser(description="requirements.txt gegen das Laufende prüfen")
    wahl.add_argument("--datei", default=STANDARD)
    args = wahl.parse_args(argv)

    try:
        anforderungen = zeilen_lesen(args.datei)
    except OSError as fehler:
        print(f"Datei nicht lesbar: {fehler}", file=sys.stderr)
        return 2
    if not anforderungen:
        print(f"Keine Anforderung mit fester Fassung in {args.datei}.", file=sys.stderr)
        return 2
    return bericht(vergleiche(anforderungen), len(anforderungen))


if __name__ == "__main__":
    sys.exit(main())
