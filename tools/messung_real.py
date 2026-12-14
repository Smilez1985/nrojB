"""messung_real.py - Wie viele Hosts gleichzeitig bringen echten Gewinn?

Anders als messung_parallel.py wird hier NICHT geschlafen, sondern wirklich
verhandelt: jeder Versuch ist ein SSH-Handshake mit falschem Passwort gegen den
eigenen sshd. Damit ist der Krypto-Anteil drin, und der ist auf einem Pi Zero 2 W
die eigentliche Rechenlast.

Gemessen wird je Stufe: Versuche je Sekunde, Rechenzeit je Versuch, CPU-Auslastung.
Daraus folgt, ab wie vielen Hosts zusätzliche Gleichzeitigkeit nichts mehr bringt.

Aufruf: python3 tools/messung_real.py [Dauer je Stufe]
"""

import os
import sys
import threading
import time

import paramiko

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rss_mb():
    for zeile in open("/proc/self/status"):
        if zeile.startswith("VmRSS"):
            return int(zeile.split()[1]) / 1024.0
    return 0.0


def cpu_ticks():
    felder = open("/proc/self/stat").read().split()
    return int(felder[13]) + int(felder[14])


ZIEL = {"host": "127.0.0.1", "port": 2222}


def ein_versuch():
    """Ein echter Anmeldeversuch gegen den Test-sshd. Immer falsch."""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ZIEL["host"], ZIEL["port"], username="messung", password="falsch",
                       timeout=10, allow_agent=False, look_for_keys=False)
    except Exception:
        pass
    finally:
        client.close()


def stufe(anzahl_jobs, dauer, faeden_je_job=4, cadence=0.25):
    ende = [time.monotonic() + dauer]
    zaehler = []
    sperre = threading.Lock()

    def faden():
        lokal = 0
        while time.monotonic() < ende[0]:
            time.sleep(cadence)
            ein_versuch()
            lokal += 1
        with sperre:
            zaehler.append(lokal)

    def job():
        faeden = [threading.Thread(target=faden) for _ in range(faeden_je_job)]
        for f in faeden:
            f.start()
        for f in faeden:
            f.join()

    basis_cpu, basis_rss = cpu_ticks(), rss_mb()
    start = time.monotonic()
    jobs = [threading.Thread(target=job) for _ in range(anzahl_jobs)]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    laufzeit = time.monotonic() - start

    versuche = sum(zaehler)
    cpu = (cpu_ticks() - basis_cpu) / 100.0
    return {
        "jobs": anzahl_jobs,
        "versuche": versuche,
        "je_s": versuche / laufzeit,
        "cpu_s": cpu,
        "cpu_pro_versuch_ms": (cpu / versuche * 1000) if versuche else 0,
        "cpu_prozent": cpu / laufzeit * 100,
        "rss_mb": rss_mb() - basis_rss,
    }


def haupt():
    dauer = float(sys.argv[1]) if len(sys.argv) > 1 else 15.0
    if len(sys.argv) > 3:
        ZIEL["host"], ZIEL["port"] = sys.argv[2], int(sys.argv[3])
    print(f"{os.cpu_count()} Kerne, Dauer je Stufe {dauer:.0f} s, "
          f"4 Fäden je Job, 250 ms Takt, echter SSH-Handshake\n")
    print("  Jobs  Versuche   je s   CPU %   CPU je Versuch   RSS+ MB")
    grundlinie = None
    for k in (1, 2, 3, 4, 6):
        m = stufe(k, dauer)
        if grundlinie is None:
            grundlinie = m["je_s"] or 1
        print(f"  {m['jobs']:4}  {m['versuche']:8}  {m['je_s']:5.1f}  "
              f"{m['cpu_prozent']:6.1f}  {m['cpu_pro_versuch_ms']:12.0f} ms  "
              f"{m['rss_mb']:7.1f}   (x{m['je_s']/grundlinie:.1f})")
    return 0


if __name__ == "__main__":
    sys.exit(haupt())
