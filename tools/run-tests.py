"""Führt alle Tests unter tests/ aus, ohne Testrahmen.

Jede Datei ist ein eigenes Programm mit Rückgabewert 0 bei Erfolg. Kein pytest:
die Tests sollen auf dem Gerät mit dem vorhandenen Python laufen, ohne
zusätzliche Abhängigkeiten.
"""

import glob
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def haupt():
    dateien = sorted(glob.glob(os.path.join(REPO, "tests", "test_*.py")))
    if not dateien:
        print("Keine Tests gefunden - das ist selbst ein Befund.")
        return 1

    fehler = 0
    for pfad in dateien:
        print(f"\n=== {os.path.relpath(pfad, REPO)}")
        ergebnis = subprocess.run([sys.executable, pfad], cwd=REPO)
        if ergebnis.returncode != 0:
            fehler += 1
            print(f"--- FEHLER: {os.path.relpath(pfad, REPO)}")
    print(f"\n{len(dateien) - fehler} von {len(dateien)} Testdateien grün")
    return 1 if fehler else 0


if __name__ == "__main__":
    sys.exit(haupt())
