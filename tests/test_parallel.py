"""HostPool: mehrere Hosts gleichzeitig, aber nie mehr als erlaubt.

Läuft ohne Testrahmen: python3 tests/test_parallel.py

Prüft die echte Klasse. Wichtig ist nicht nur, dass am Ende alle Ergebnisse da
sind, sondern dass die Grenze eingehalten wird und ein Fehler eines Hosts die
anderen nicht mitreißt.
"""

import os
import sys
import threading
import time

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

from parallel import HostPool  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def test_grenze():
    print("Grenze wird eingehalten")
    pool = HostPool(2)
    laufend = []
    sperre = threading.Lock()

    def aufgabe(host):
        with sperre:
            laufend.append(host)
        time.sleep(0.05)
        return host

    ergebnisse = pool.ausfuehren([f"h{i}" for i in range(6)], aufgabe)

    fehler = 0
    fehler += pruefe(len(ergebnisse) == 6, "alle sechs Hosts geliefert")
    fehler += pruefe(pool.hoechstgleich == 2, f"nie mehr als 2 gleichzeitig (war {pool.hoechstgleich})")
    fehler += pruefe(len(set(laufend)) == 6, "jeder Host genau einmal")
    return fehler


def test_sequenziell():
    print("anzahl=1 laeuft nacheinander")
    pool = HostPool(1)
    reihenfolge = []

    def aufgabe(host):
        reihenfolge.append(host)
        return host

    pool.ausfuehren(["a", "b", "c"], aufgabe)
    return pruefe(reihenfolge == ["a", "b", "c"] and pool.hoechstgleich == 1,
                  "Reihenfolge eingehalten, nie zwei gleichzeitig")


def test_fehler():
    print("Ein Fehler bleibt bei seinem Host")
    pool = HostPool(3)

    def aufgabe(host):
        if host == "b":
            raise RuntimeError("kaputt")
        return True

    ergebnisse = pool.ausfuehren(["a", "b", "c"], aufgabe)
    fehler = 0
    fehler += pruefe(ergebnisse.get("a") is True and ergebnisse.get("c") is True,
                     "die anderen Hosts laufen weiter")
    fehler += pruefe(ergebnisse.get("b") is False, "der kaputte Host meldet False")
    return fehler


def test_leer():
    print("Leere Liste")
    pool = HostPool(3)
    return pruefe(pool.ausfuehren([], lambda h: True) == {}, "nichts zu tun, nichts kaputt")


def test_unsinn():
    print("Unbrauchbare Fadenzahl")
    fehler = 0
    for wert, erwartet in (("viel", 2), (0, 1), (-5, 1), (None, 2)):
        pool = HostPool(wert)
        fehler += pruefe(pool.anzahl == erwartet, f"{wert!r} -> {pool.anzahl}")
    return fehler


def test_nur_hashbar():
    print("Zeilen als Schluessel fliegen auf")
    pool = HostPool(2)
    try:
        pool.ausfuehren([{"IPs": "1.2.3.4"}], lambda h: True)
        ergebnis = False
    except TypeError:
        ergebnis = True
    return pruefe(ergebnis, "dict als Host wird abgelehnt (und nicht still verschluckt)")


def test_rueckfall():
    print("Kaputter Pool: nacheinander statt Abbruch")
    import parallel

    class Kaputt:
        def __init__(self, *_a, **_k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def submit(self, *_a, **_k):
            raise RuntimeError("cannot schedule new futures after interpreter shutdown")

    # setattr/getattr statt Zuweisung: die Typprüfung soll hier nicht meckern,
    # der Austausch ist Absicht.
    alt = getattr(parallel, "ThreadPoolExecutor")
    setattr(parallel, "ThreadPoolExecutor", Kaputt)
    try:
        pool = parallel.HostPool(3)
        ergebnisse = pool.ausfuehren(["a", "b"], lambda h: True)
    finally:
        setattr(parallel, "ThreadPoolExecutor", alt)
    return pruefe(ergebnisse == {"a": True, "b": True},
                  "der Lauf geht weiter, statt zu sterben")


def haupt():
    fehler = (test_grenze() + test_sequenziell() + test_fehler() +
              test_leer() + test_unsinn() + test_nur_hashbar() + test_rueckfall())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
