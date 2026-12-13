"""Update-Prüfung: Rückstand, Arbeitsbaum, und was daraus folgt.

Läuft ohne Testrahmen: python3 tests/test_updates.py

Kein echtes git, kein Netz: der git-Aufruf wird ersetzt, damit jede Lage
nachstellbar ist - aktuell, hinter, voraus, kein Fernzweig, git fehlt, schmutziger
Baum.
"""

import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import updates  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def git_aus(antworten):
    """Baut ein git-Ersatzprogramm aus einem Wörterbuch {argumentschluessel: (rc, aus)}."""
    aufrufe = []

    def git(argumente, repo, timeout=45):
        aufrufe.append(" ".join(argumente))
        for schluessel, wert in antworten.items():
            if " ".join(argumente).startswith(schluessel):
                return wert
        return 1, "unerwarteter Aufruf: " + " ".join(argumente)

    return git, aufrufe


def lage(**werte):
    """Standardantworten für ein Gerät, das auf origin/entwicklung schaut."""
    antworten = {
        "rev-parse --abbrev-ref HEAD": (0, "entwicklung"),
        "rev-parse --short HEAD": (0, "17fc302"),
        "status --porcelain": (0, ""),
        "fetch origin entwicklung": (0, ""),
        "rev-parse --short origin/entwicklung": (0, "d43b945"),
        "rev-list --count HEAD..origin/entwicklung": (0, "50"),
        "rev-list --count origin/entwicklung..HEAD": (0, "0"),
    }
    antworten.update(werte)
    return antworten


def test_hinter():
    print("Gerät liegt zurück")
    git, aufrufe = git_aus(lage())
    daten = updates.pruefen("/repo", holen=True, git=git)
    fehler = 0
    fehler += pruefe(daten["zustand"] == "hinter", f"Zustand {daten['zustand']}")
    fehler += pruefe(daten["hinter"] == 50, f"50 Commits (war {daten['hinter']})")
    fehler += pruefe(daten["head"] == "17fc302" and daten["ziel"] == "d43b945",
                     "beide Stände genannt")
    fehler += pruefe("50 Commits hinter origin/entwicklung" in updates.satz(daten),
                     f"Satz: {updates.satz(daten)}")
    return fehler


def test_aktuell():
    print("Gerät ist aktuell")
    git, _ = git_aus(lage(**{"rev-list --count HEAD..origin/entwicklung": (0, "0")}))
    daten = updates.pruefen("/repo", holen=True, git=git)
    fehler = pruefe(daten["zustand"] == "aktuell", f"Zustand {daten['zustand']}")
    fehler += pruefe("auf dem Stand" in updates.satz(daten), f"Satz: {updates.satz(daten)}")
    return fehler


def test_vorsprung():
    print("Gerät ist weiter als die Veröffentlichung")
    git, _ = git_aus(lage(**{
        "rev-list --count HEAD..origin/entwicklung": (0, "0"),
        "rev-list --count origin/entwicklung..HEAD": (0, "3"),
    }))
    daten = updates.pruefen("/repo", holen=True, git=git)
    return pruefe(daten["zustand"] == "vorsprung", f"Zustand {daten['zustand']}")


def test_schmutz():
    print("Arbeitsbaum verändert wird immer gemeldet")
    git, _ = git_aus(lage(**{"status --porcelain": (0, " M a.py\n M b.py\n?? c.txt")}))
    daten = updates.pruefen("/repo", holen=False, git=git)
    fehler = pruefe(daten["schmutz"] == 3, f"drei Dateien (war {daten['schmutz']})")
    fehler += pruefe("3 Dateien im Arbeitsbaum" in updates.satz(daten),
                     f"Satz: {updates.satz(daten)}")
    # ohne Netz darf der Rückstand fehlen, aber der Zustand muss es sagen
    fehler += pruefe(daten["zustand"] in ("hinter", "aktuell"),
                     "ohne Holen wird gegen den letzten bekannten Fernstand gemessen")
    return fehler


def test_kein_fastforward():
    print("Kein Fernzweig")
    git, _ = git_aus(lage(**{"rev-parse --short origin/entwicklung": (128, "unbekannt")}))
    daten = updates.pruefen("/repo", holen=True, git=git)
    fehler = pruefe(daten["zustand"] == "unbekannt", "Zustand bleibt unbekannt")
    fehler += pruefe("keine Fernverbindung" in daten["fehler"], f"Grund: {daten['fehler']}")
    fehler += pruefe("nicht messbar" in updates.satz(daten), "Satz sagt es auch")
    return fehler


def test_holen_scheitert():
    print("Holen scheitert (kein Netz)")
    git, _ = git_aus(lage(**{"fetch origin entwicklung": (1, "Could not resolve host")}))
    daten = updates.pruefen("/repo", holen=True, git=git)
    fehler = pruefe(daten["zustand"] == "unbekannt", "kein Zustand behauptet")
    fehler += pruefe("Holen gescheitert" in daten["fehler"], f"Grund: {daten['fehler']}")
    return fehler


def test_kein_git():
    print("git fehlt")
    git, _ = git_aus({})
    daten = updates.pruefen("/repo", holen=True, git=git)
    return pruefe(daten["zustand"] == "unbekannt" and "kein Zweig" in daten["fehler"],
                  f"Grund: {daten['fehler']}")


def test_kein_repo():
    print("Kein Repo, nur ein Verzeichnis")
    git, _ = git_aus({"rev-parse --abbrev-ref HEAD": (128, "fatal: not a git repository")})
    daten = updates.pruefen("/repo", holen=True, git=git)
    return pruefe(daten["fehler"] and daten["zustand"] == "unbekannt", f"Grund: {daten['fehler']}")


def test_hole_blockiert_nicht():
    print("hole() blockiert nie")
    import time
    start = time.monotonic()
    daten = updates.hole("/repo", {"update_check_hours": 1}, holen=False)
    dauer = time.monotonic() - start
    fehler = pruefe(dauer < 0.5, f"sofort zurück ({dauer*1000:.0f} ms)")
    fehler += pruefe(isinstance(daten, dict), "es kommt ein Ergebnis")
    return fehler


def haupt():
    fehler = (test_hinter() + test_aktuell() + test_vorsprung() + test_schmutz() +
              test_kein_fastforward() + test_holen_scheitert() + test_kein_git() +
              test_kein_repo() + test_hole_blockiert_nicht())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
