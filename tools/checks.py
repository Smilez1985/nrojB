#!/usr/bin/env python3
"""Prüfstufen für dieses Repo — jede Stufe eigenständig, jede selbstheilend.

Warum so: Fehlt auf einem Gerät ein Werkzeug, ist „rot, aber benannt" nicht
genug. Die Stufe installiert das Fehlende und wiederholt sich einmal. Erst wenn
die Installation scheitert, ist die Stufe rot — und dann mit Grund.

Aufruf:
    python3 tools/checks.py              # alle Stufen
    python3 tools/checks.py ty ruff      # nur diese
    python3 tools/checks.py --list       # Stufen anzeigen
    python3 tools/checks.py --no-install # nichts nachinstallieren (CI-Prüfmodus)

Rückgabe: 0 wenn alle Stufen grün, 1 sonst.
"""

import os
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
INSTALL = "--no-install" not in sys.argv


def lauf(befehl, timeout=600, cwd=REPO):
    """Befehl ausführen, Ausgabe und Rückgabewert zurückgeben."""
    try:
        p = subprocess.run(befehl, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"nicht gefunden: {befehl[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Zeitüberschreitung nach {timeout}s: {' '.join(befehl)}"


# -- Installation ------------------------------------------------------
def installiere_pip(paket, version=None):
    ziel = f"{paket}=={version}" if version else paket
    rc, aus = lauf([PY, "-m", "pip", "install", "-q", "--disable-pip-version-check", ziel], timeout=900)
    return rc == 0, (f"pip install {ziel}" if rc == 0 else aus[-400:])


def installiere_apt(paket):
    if shutil.which("apt-get"):
        rc, aus = lauf(["sudo", "-n", "apt-get", "install", "-y", "-qq", paket], timeout=900)
        if rc == 0:
            return True, f"apt install {paket}"
        return False, aus[-400:]
    if shutil.which("apk"):
        rc, aus = lauf(["apk", "add", "--no-cache", paket], timeout=900)
        return rc == 0, (f"apk add {paket}" if rc == 0 else aus[-400:])
    return False, "weder apt-get noch apk vorhanden"


def installiere_binary(name, url):
    """Für Werkzeuge, die es nicht als Paket gibt (actionlint)."""
    ziel = os.path.join("/usr/local/bin", name)
    if not os.access("/usr/local/bin", os.W_OK):
        ziel = os.path.expanduser(f"~/.local/bin/{name}")
        os.makedirs(os.path.dirname(ziel), exist_ok=True)
    rc, aus = lauf(["sh", "-c", f"curl -fsSL {url} | tar -xz -C /tmp && install -m755 /tmp/{name} {ziel}"],
                   timeout=300)
    return rc == 0, (f"{name} nach {ziel}" if rc == 0 else aus[-400:])


# -- Die Stufen --------------------------------------------------------
# Paketname -> Modulname. Beides ist NICHT dasselbe: pillow heisst als Modul
# PIL, pysmb heisst smb, python-nmap heisst nmap. Wer hier den Paketnamen zum
# Importieren nimmt, haelt installierte Pakete faelschlich fuer fehlend.
ABHAENGIGKEITEN = [
    ("pillow", "PIL"),
    ("numpy", "numpy"),
    ("pandas", "pandas"),
    ("rich", "rich"),
    ("paramiko", "paramiko"),
    ("requests", "requests"),
    ("sqlalchemy", "sqlalchemy"),
    ("pymysql", "pymysql"),
    ("pysmb", "smb"),
]


def _import_geht(modul):
    rc, _ = lauf([PY, "-c", f"import {modul}"], timeout=60)
    return rc == 0


def sicherstellen_abhaengigkeiten():
    """Pakete nachziehen, damit ty ihre Typen sieht.

    Nur Wheels, nie Quellbau: ein Übersetzungslauf würde die Stufe minutenlang
    blockieren und wäre auf dem Runner eine andere Umgebung als hier. Was nicht
    als Wheel kommt, bleibt unaufgelöst — dafür steht import-not-found in
    pyproject.toml auf ignore.
    """
    fehlend, nachgezogen = [], []
    for paket, modul in ABHAENGIGKEITEN:
        if _import_geht(modul):
            continue
        rc, aus = lauf([PY, "-m", "pip", "install", "-q", "--only-binary=:all:",
                        "--disable-pip-version-check", paket], timeout=600)
        if rc != 0:
            fehlend.append(paket)
            continue
        if _import_geht(modul):
            nachgezogen.append(paket)
        else:
            fehlend.append(paket)

    if not nachgezogen and not fehlend:
        return True, "Abhängigkeiten vorhanden"
    if fehlend:
        return True, f"nachgezogen: {', '.join(nachgezogen) or '—'}; ohne Wheel: {', '.join(fehlend)}"
    return True, "nachgezogen"


def stufe_ty():
    """Typprüfung (astral). Konfiguration in pyproject.toml, Altlast in der Baseline."""
    def vorbereiten():
        ok, meldung = sicherstellen_abhaengigkeiten()
        if meldung not in ("Abhängigkeiten vorhanden", "nachinstalliert"):
            print(f"[ty] {meldung}")
        ok2, meldung2 = installiere_pip("ty", "1.1.0")
        return ok2, meldung2
    befehl = ["ty", "check", ".", "--baseline", "ty-baseline.json"]
    return befehl, "1.1.0", vorbereiten, sicherstellen_abhaengigkeiten


def stufe_ruff():
    """Lint (astral). Konfiguration in pyproject.toml, kein Autofix im Prüflauf."""
    befehl = ["ruff", "check", "--no-fix", "."]
    return befehl, None, lambda: installiere_pip("ruff")


def stufe_shellcheck():
    """Shell-Skripte."""
    skripte = []
    for wurzel, _, dateien in os.walk(REPO):
        if "/.git" in wurzel:
            continue
        for d in dateien:
            if d.endswith(".sh"):
                skripte.append(os.path.join(wurzel, d))
    befehl = ["shellcheck", "--severity=error"] + sorted(skripte) if skripte else ["true"]
    return befehl, None, lambda: installiere_apt("shellcheck")


def stufe_actionlint():
    """GitHub-Workflows."""
    befehl = ["actionlint"]
    url = ("https://github.com/rhysd/actionlint/releases/download/"
           "v1.7.7/actionlint_1.7.7_linux_arm64.tar.gz")
    if os.uname().machine in ("x86_64", "AMD64"):
        url = url.replace("arm64", "amd64")
    return befehl, None, lambda: installiere_binary("actionlint", url)


def stufe_tests():
    """Die eigenen Tests (tests/test_*.py, ohne Rahmen).

    Die Tests rufen die echten Funktionen der Aktionen auf, also müssen deren
    Laufzeit-Abhängigkeiten da sein: rich (Protokollierung) und pysmb (SMB).
    """
    def vorbereiten():
        fehlend = []
        # rich: logger.py; Pillow: shared.py; pysmb: actions/steal_files_smb.py.
        # pandas braucht es nicht mehr, seit utils.py den Scanner per Namen laedt.
        for paket in ("rich", "pysmb", "pillow", "cryptography"):
            ok, meldung = installiere_pip(paket)
            if not ok:
                fehlend.append(meldung)
        return (not fehlend), ("Abhängigkeiten vorhanden" if not fehlend else "; ".join(fehlend))

    # Feld 2 laeuft nur, wenn das Werkzeug fehlt (rc 127); Feld 3 laeuft immer.
    # Die Abhaengigkeiten gehoeren deshalb auf Platz 3 - vorher standen sie auf 2
    # und die CI lief ohne rich weiter, waehrend der Sandkasten gruen war.
    # Der eigene Interpreter, nicht "python3" aus dem PATH: auf dem Geraet
    # laeuft die Stufe im venv des Dienstes, und dort liegen rich und pysmb.
    # Mit dem System-python3 fiel sie mit "No module named 'rich'" um, obwohl
    # die Tests direkt aufgerufen alle gruen waren - gemessen am 12.12.2026.
    return [PY, "tools/run-tests.py"], None, vorbereiten, vorbereiten

STUFEN = {
    "tests": stufe_tests,
    "ty": stufe_ty,
    "ruff": stufe_ruff,
    "shellcheck": stufe_shellcheck,
    "actionlint": stufe_actionlint,
}


def ausfuehren(name):
    """Eine Stufe laufen lassen; fehlt das Werkzeug, installieren und wiederholen."""
    eintrag = STUFEN[name]()
    befehl, installieren = eintrag[0], eintrag[2]
    vorbereiten = eintrag[3] if len(eintrag) > 3 else None
    start = time.time()

    # Vorbereitung laeuft IMMER, nicht nur wenn ein Werkzeug fehlt: fehlende
    # Abhaengigkeiten sind kein fehlendes Werkzeug und wurden sonst uebersehen.
    if vorbereiten and INSTALL:
        ok, meldung = vorbereiten()
        if meldung not in ("Abhängigkeiten vorhanden", "nachinstalliert"):
            print(f"[{name}] {meldung}", flush=True)
        if not ok:
            return name, False, f"Vorbereitung fehlgeschlagen: {meldung}", time.time() - start

    rc, aus = lauf(befehl)

    if rc == 127 and INSTALL:
        print(f"[{name}] Werkzeug fehlt — wird installiert …", flush=True)
        ok, meldung = installieren()
        if not ok:
            return name, False, f"Installation fehlgeschlagen: {meldung}", time.time() - start
        rc, aus = lauf(befehl)          # Wiederholung nach der Installation
        if rc == 127:
            return name, False, "nach der Installation weiterhin nicht auffindbar", time.time() - start

    dauer = time.time() - start
    if rc == 0:
        return name, True, "ok", dauer
    if rc == 124:
        return name, False, aus, dauer
    # Bei einer roten Stufe zaehlt die Zeile, die den Fehler nennt - nicht die
    # letzten Zeilen der Ausgabe (dort standen einmal nur Thread-Tracebacks).
    alle = [z for z in aus.strip().splitlines() if z.strip()]
    fehler = [z for z in alle if "FEHLER" in z or "FAIL" in z][:15]
    zeilen = alle[-12:]
    return name, False, "\n".join(fehler + ["..."] + zeilen), dauer


def haupt():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--list" in sys.argv:
        for name in STUFEN:
            print(name, "—", (STUFEN[name].__doc__ or "").strip().splitlines()[0])
        return 0

    namen = args or list(STUFEN)
    unbekannt = [n for n in namen if n not in STUFEN]
    if unbekannt:
        print(f"unbekannte Stufe(n): {', '.join(unbekannt)}", file=sys.stderr)
        return 2

    ergebnisse = []
    for name in namen:
        print(f"\n=== {name}", flush=True)
        ergebnis = ausfuehren(name)
        ergebnisse.append(ergebnis)
        status = "OK" if ergebnis[1] else "FEHLER"
        print(f"[{name}] {status} ({ergebnis[3]:.1f}s)")
        if not ergebnis[1]:
            print(ergebnis[2], flush=True)

    print("\n=== Zusammenfassung")
    for name, ok, _, dauer in ergebnisse:
        print(f"  {'OK   ' if ok else 'ROT  '} {name:12} {dauer:5.1f}s")
    return 0 if all(e[1] for e in ergebnisse) else 1


if __name__ == "__main__":
    sys.exit(haupt())
