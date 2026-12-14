"""messung_parallel.py - Wie viele Hosts gleichzeitig sind auf diesem Gerät machbar?

Misst drei Dinge:
  1. Speicher je Host-Job (das ist die echte Grenze, nicht die CPU)
  2. Rechenzeit und Durchsatz bei 1..6 gleichzeitigen Jobs
  3. was das ganze Gerät noch frei hat

Der Speicher wird mit dem ECHTEN Verbinder gemessen (FTPConnector.__init__), nicht
geschätzt: der liest die NetKB-Datei per pandas und die Wortlisten. Genau das
kostet, wenn mehrere Hosts gleichzeitig laufen.

Aufruf:  python3 tools/messung_parallel.py
"""

import os
import sys
import threading
import time

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)


def rss_mb():
    for zeile in open("/proc/self/status"):
        if zeile.startswith("VmRSS"):
            return int(zeile.split()[1]) / 1024.0
    return 0.0


def frei_mb():
    """MemAvailable in MB."""
    for zeile in open("/proc/meminfo"):
        if zeile.startswith("MemAvailable"):
            return int(zeile.split()[1]) / 1024.0
    return 0.0


def cpu_ticks():
    felder = open("/proc/self/stat").read().split()
    return int(felder[13]) + int(felder[14])


class SharedAttrappe:
    """Nur die Felder, die der Verbinder im Konstruktor anfasst."""

    def __init__(self):
        # Pfade wie in shared.py: data/netkb.csv und die Wortlisten unter
        # data/input/dictionary/. Beim ersten Anlauf standen hier falsche Pfade,
        # die Messung lief gegen eine Ausnahme statt gegen echte Daten.
        self.netkbfile = os.path.join(WURZEL, "data", "netkb.csv")
        self.usersfile = os.path.join(WURZEL, "data", "input", "dictionary", "users.txt")
        self.passwordsfile = os.path.join(WURZEL, "data", "input", "dictionary", "passwords.txt")
        self.config = {}
        self.orchestrator_should_exit = False
        # Ergebnisdateien der Verbinder - nur Pfade, angefasst wird nichts.
        self.ftpfile = os.path.join(WURZEL, "data", "output", "ftp.txt")
        self.outputdir = os.path.join(WURZEL, "data", "output")


def speicher_je_job(anzahl):
    """Erzeugt `anzahl` echte Verbinder und misst den Speicherzuwachs."""
    from actions.ftp_connector import FTPConnector

    vorher = rss_mb()
    verbinder = [FTPConnector(SharedAttrappe()) for _ in range(anzahl)]
    nachher = rss_mb()
    # Objekte am Leben halten, bis gemessen ist
    assert len(verbinder) == anzahl
    return (nachher - vorher) / anzahl, nachher - vorher


def durchsatz(anzahl_jobs, dauer=10.0, faeden_je_job=4, cadence=0.25):
    """Simuliert `anzahl_jobs` Host-Jobs mit je 4 Fäden und Takt."""
    zaehler = []
    ende = []

    def faden(sammel):
        while time.monotonic() < ende[0]:
            time.sleep(cadence)
            sammel.append(1)

    def job():
        sammel = []
        faeden = [threading.Thread(target=faden, args=(sammel,)) for _ in range(faeden_je_job)]
        for f in faeden:
            f.start()
        for f in faeden:
            f.join()
        zaehler.append(len(sammel))

    basis_rss, basis_cpu = rss_mb(), cpu_ticks()
    ende.append(time.monotonic() + dauer)
    start = time.monotonic()
    jobs = [threading.Thread(target=job) for _ in range(anzahl_jobs)]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    laufzeit = time.monotonic() - start

    cpu = (cpu_ticks() - basis_cpu) / 100.0 / laufzeit * 100.0
    return {
        "jobs": anzahl_jobs,
        "versuche": sum(zaehler),
        "versuche_s": round(sum(zaehler) / laufzeit, 1),
        "cpu_prozent": round(cpu, 1),
        "rss_zuwachs_mb": round(rss_mb() - basis_rss, 1),
        "faeden": threading.active_count(),
    }


def haupt():
    print(f"Gerät: {os.uname().machine}, {os.cpu_count()} Kerne")
    print(f"frei vorher: {frei_mb():.0f} MB | eigener RSS: {rss_mb():.1f} MB\n")

    print("1) Speicher je Host-Job (echter FTPConnector)")
    for anzahl in (1, 3, 5):
        je, gesamt = speicher_je_job(anzahl)
        print(f"   {anzahl} Verbinder: {gesamt:6.1f} MB gesamt, {je:5.1f} MB je Job")

    print("\n2) Gleichzeitigkeit (je Job 4 Fäden, 250 ms Takt, 10 s)")
    print("   Jobs  Versuche   je s    CPU %   RSS+ MB")
    for anzahl in (1, 2, 3, 4, 6):
        m = durchsatz(anzahl)
        print(f"   {m['jobs']:4}  {m['versuche']:8}  {m['versuche_s']:6.1f}  "
              f"{m['cpu_prozent']:6.1f}  {m['rss_zuwachs_mb']:6.1f}")

    print(f"\nfrei nachher: {frei_mb():.0f} MB | eigener RSS: {rss_mb():.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(haupt())
