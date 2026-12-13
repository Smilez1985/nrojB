"""updates.py - Steht dieses Gerät hinter der Veröffentlichung?

Die Frage ist einfach, die Antwort hat drei Teile, und alle drei sind nötig:

  1. Wie weit liegt der Stand zurück? (`hinter` Commits)
  2. Ist der Arbeitsbaum sauber? Ein schmutziger Baum verhindert jedes
     `git pull`, und ohne diese Zahl sähe die Anzeige "aktuell" aus, obwohl ein
     Update scheitern würde.
  3. Ist es überhaupt ein Repo mit Fernverbindung? Sonst gibt es nichts zu
     vergleichen, und das wird gesagt statt verschwiegen.

Das Einspielen bleibt Handarbeit - hier wird nur gemessen und angezeigt. Ein
Knopf, der `git pull` auslöst, wäre eine zweite Wahrheit über denselben Stand.

Netzzugriff nur beim Holen (`holen=True`); das Ergebnis wird für
`update_check_hours` gehalten, damit nicht bei jedem Seitenaufbau gefragt wird.
"""

import os
import subprocess
import threading
import time
from dataclasses import dataclass

HIER = os.path.dirname(os.path.abspath(__file__))
HALTBARKEIT = 6 * 3600          # Sekunden, wenn nichts anderes eingestellt ist

@dataclass
class Zustand:
    """Was zuletzt gemessen wurde."""
    daten: dict | None = None
    zeit: float = 0.0
    laeuft: bool = False


_gesperrt = threading.Lock()
_stand = Zustand()


def _git_standard(argumente, repo, timeout=45):
    """git aufrufen. Rückgabe: (rc, ausgabe) - nie eine Ausnahme."""
    try:
        ergebnis = subprocess.run(
            ["git", "-C", repo] + argumente,
            capture_output=True, text=True, timeout=timeout)
        return ergebnis.returncode, (ergebnis.stdout or ergebnis.stderr or "").strip()
    except FileNotFoundError:
        return 127, "git nicht gefunden"
    except subprocess.TimeoutExpired:
        return 124, "git hat zu lange gebraucht"
    except Exception as fehler:              # noqa: BLE001 - nie abstürzen
        return 1, str(fehler)


def _zahl(text):
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return None


def pruefen(repo=HIER, holen=True, git=None):
    """Den Stand gegen die Fernverbindung messen."""
    git = git or _git_standard
    ergebnis = {
        "zeit": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "repo": repo,
        "zweig": None,
        "fern": None,
        "head": None,
        "ziel": None,
        "hinter": None,
        "vorsprung": None,
        "schmutz": None,
        "zustand": "unbekannt",
        "fehler": "",
    }

    rc, zweig = git(["rev-parse", "--abbrev-ref", "HEAD"], repo)
    if rc != 0 or not zweig or zweig == "HEAD":
        ergebnis["fehler"] = f"kein Zweig erkennbar: {zweig}"
        return ergebnis
    ergebnis["zweig"] = zweig
    ergebnis["fern"] = f"origin/{zweig}"

    rc, head = git(["rev-parse", "--short", "HEAD"], repo)
    if rc == 0:
        ergebnis["head"] = head
    else:
        ergebnis["fehler"] = f"HEAD nicht lesbar: {head}"
        return ergebnis

    # Arbeitsbaum: zaehlt immer, auch ohne Netz.
    rc, schmutz = git(["status", "--porcelain"], repo)
    if rc == 0:
        ergebnis["schmutz"] = len([z for z in schmutz.splitlines() if z.strip()])

    if holen:
        rc, meldung = git(["fetch", "origin", zweig], repo, 60)
        if rc != 0:
            ergebnis["fehler"] = f"Holen gescheitert: {meldung}"
            return ergebnis

    rc, ziel = git(["rev-parse", "--short", ergebnis["fern"]], repo)
    if rc != 0:
        ergebnis["fehler"] = f"keine Fernverbindung {ergebnis['fern']}"
        return ergebnis
    ergebnis["ziel"] = ziel

    rc, hinter = git(["rev-list", "--count", f"HEAD..{ergebnis['fern']}"], repo)
    ergebnis["hinter"] = _zahl(hinter) if rc == 0 else None
    rc, vorsprung = git(["rev-list", "--count", f"{ergebnis['fern']}..HEAD"], repo)
    ergebnis["vorsprung"] = _zahl(vorsprung) if rc == 0 else None

    if ergebnis["hinter"] is None:
        ergebnis["fehler"] = "Abstand nicht messbar"
        return ergebnis

    if ergebnis["hinter"] > 0:
        ergebnis["zustand"] = "hinter"
    elif (ergebnis["vorsprung"] or 0) > 0:
        ergebnis["zustand"] = "vorsprung"
    else:
        ergebnis["zustand"] = "aktuell"
    return ergebnis


def _im_hintergrund(repo, holen):
    try:
        daten = pruefen(repo, holen=holen)
    except Exception as fehler:              # noqa: BLE001
        daten = {"zustand": "unbekannt", "fehler": str(fehler)}
    with _gesperrt:
        _stand.daten = daten
        _stand.zeit = time.time()
        _stand.laeuft = False


def hole(repo=HIER, konfiguration=None, holen=True):
    """Stand liefern; rechnet im Hintergrund, blockiert nie."""
    halte = HALTBARKEIT
    try:
        halte = max(300, int(float((konfiguration or {}).get("update_check_hours",
                                                             HALTBARKEIT / 3600)) * 3600))
    except (TypeError, ValueError):
        pass

    with _gesperrt:
        frisch = _stand.daten is not None and time.time() - _stand.zeit < halte
        if frisch:
            return _stand.daten
        if not _stand.laeuft:
            _stand.laeuft = True
            threading.Thread(target=_im_hintergrund, args=(repo, holen), daemon=True).start()
        return _stand.daten or {"zustand": "unbekannt", "fehler": "erste Messung läuft"}


def satz(daten):
    """Ein Satz für die Anzeige, aus den Zahlen gebaut."""
    zustand = (daten or {}).get("zustand")
    if zustand == "hinter":
        text = f"{(daten or {}).get('hinter')} Commits hinter {daten.get('fern')}"
    elif zustand == "vorsprung":
        text = f"{(daten or {}).get('vorsprung')} Commits voraus"
    elif zustand == "aktuell":
        text = "auf dem Stand der Veröffentlichung"
    else:
        text = "Stand nicht messbar: " + ((daten or {}).get("fehler") or "unbekannt")
    schmutz = (daten or {}).get("schmutz")
    if schmutz:
        text += f"; {schmutz} Dateien im Arbeitsbaum verändert"
    return text
