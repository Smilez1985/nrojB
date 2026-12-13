"""parallel.py - Mehrere Hosts gleichzeitig bearbeiten.

Eine Sperre oder eine Pause auf Host A soll nicht den ganzen Lauf anhalten. Diese
Klasse führt eine Aufgabe je Host aus, mit begrenzter Gleichzeitigkeit.

Warum Fäden und kein Kern-Pinning: Ein Anmeldeversuch besteht zu über 80 % aus
Warten auf das Gegenüber (gemessen 5,8 ms Rechenzeit bei 35 ms Wanduhr). Kerne
zuzuteilen bringt dafür nichts; die Grenze ist die Geduld der Ziele und der
Speicher. Zwei bis drei Hosts gleichzeitig teilen sich einen Prozess und damit
den Speicher - ein Prozess je Host wäre auf einem Gerät mit 462 MB die falsche
Antwort.

Fehler eines Hosts bleiben bei diesem Host: sie werden gesammelt und gemeldet,
aber sie brechen die anderen nicht ab.
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed


class HostPool:
    """Führt `aufgabe(host)` für viele Hosts aus, höchstens `anzahl` gleichzeitig."""

    def __init__(self, anzahl=2, logger=None):
        try:
            anzahl = int(anzahl)
        except (TypeError, ValueError):
            anzahl = 2
        self.anzahl = max(1, anzahl)
        self._logger = logger
        self._sperre = threading.Lock()
        self.laeuft = 0
        self.hoechstgleich = 0      # Beleg für die Gleichzeitigkeit

    def _zaehlen(self, richtung):
        with self._sperre:
            self.laeuft += richtung
            if self.laeuft > self.hoechstgleich:
                self.hoechstgleich = self.laeuft

    def ausfuehren(self, hosts, aufgabe):
        """Führt die Aufgabe je Host aus. Rückgabe: {host: Ergebnis}.

        `hosts` muss hashbar sein - eine IP, ein Name, ein Tupel. Eine
        Zeilenkopie (dict) taugt nicht als Schluessel und fliegt hier auf.
        """
        ergebnisse = {}
        if not hosts:
            return ergebnisse
        if self.anzahl == 1 or len(hosts) == 1:
            # Auch hier ueber den Zaehler: sonst behauptet die Bilanz "nie
            # gleichzeitig", obwohl es der einzige Weg war.
            for host in hosts:
                ergebnisse[host] = self._geschuetzt(aufgabe, host)
            return ergebnisse

        try:
            return self._mit_pool(hosts, aufgabe, ergebnisse)
        except RuntimeError as fehler:
            # Kommt vor, wenn der Prozess schon im Herunterfahren ist
            # ("cannot schedule new futures after interpreter shutdown").
            # Dann lieber nacheinander weiterarbeiten, als den Lauf zu verlieren.
            if self._logger:
                self._logger.error(f"Pool nicht nutzbar ({fehler}) - nacheinander")
            for host in hosts:
                try:
                    ergebnisse[host] = aufgabe(host)
                except Exception as host_fehler:
                    ergebnisse[host] = False
                    if self._logger:
                        self._logger.error(f"Host {host} abgebrochen: {host_fehler}")
            return ergebnisse

    def _mit_pool(self, hosts, aufgabe, ergebnisse):
        with ThreadPoolExecutor(max_workers=self.anzahl) as pool:
            zukuenfte = {}
            for host in hosts:
                zukuenfte[pool.submit(self._geschuetzt, aufgabe, host)] = host
            for zukunft in as_completed(zukuenfte):
                host = zukuenfte[zukunft]
                try:
                    ergebnisse[host] = zukunft.result()
                except Exception as fehler:
                    ergebnisse[host] = False
                    if self._logger:
                        self._logger.error(f"Host {host} abgebrochen: {fehler}")
        return ergebnisse

    def _geschuetzt(self, aufgabe, host):
        self._zaehlen(+1)
        try:
            return aufgabe(host)
        finally:
            self._zaehlen(-1)
