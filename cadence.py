"""cadence.py - Taktung für Anmeldeversuche.

Bjorn hat bisher mit 40 Fäden ohne Pause geraten. Gegen einen Rasen von
Versuchszahlen antwortet echte Hardware mit Sperren, und ein gesperrtes Konto
ist schlimmer als ein nicht gefundenes Passwort: der Besitzer merkt es, und für
den Rest des Laufs ist der Host verloren.

Drei Stellschrauben, alle in `shared_config.json`:

    takt_threads            Fäden je Ziel (Vorgabe 4, vorher fest 40)
    takt_pause_ms           Pause zwischen zwei Versuchen (Vorgabe 250)
    takt_sperre_nach        Fehlschläge bis zur Sperre   (Vorgabe 20, 0 = aus)
    takt_sperre_sekunden    Dauer der Sperre             (Vorgabe 300)

Die Sperre gilt je Objekt, also je Ziel und Verbinder. `warten()` ist die eine
Stelle, an der geschlafen wird; wer sie vor jedem Versuch aufruft, ist getaktet.

Schlafen und Uhr sind austauschbar, damit der Test nicht wirklich wartet.
"""

import threading
import time


class Takt:
    """Taktung für einen Verbinder gegen ein Ziel."""

    def __init__(self, konfig=None, schlafen=time.sleep, uhr=time.monotonic):
        konfig = konfig or {}

        def zahl(name, vorgabe, art=float):
            try:
                wert = art(konfig.get(name, vorgabe))
            except (TypeError, ValueError):
                return art(vorgabe)
            return wert

        self.threads = max(1, zahl("takt_threads", 4, int))
        self.pause = max(0.0, zahl("takt_pause_ms", 250) / 1000.0)
        self.sperre_nach = max(0, zahl("takt_sperre_nach", 20, int))
        self.sperre_dauer = max(0.0, zahl("takt_sperre_sekunden", 300))

        self._schlafen = schlafen
        self._uhr = uhr
        self._sperre = threading.Lock()
        self._fehlschlaege = 0
        self._gesperrt_bis = 0.0
        self.gesamt = 0        # Versuche, für die Bilanz im Protokoll
        self.gesperrt = 0      # wie oft die Sperre griff

    def warten(self):
        """Pause vor einem Versuch; hält auch die Sperre ein."""
        with self._sperre:
            bis = self._gesperrt_bis
        rest = bis - self._uhr()
        if rest > 0:
            self._schlafen(rest)
            with self._sperre:
                if self._uhr() >= self._gesperrt_bis:
                    self._gesperrt_bis = 0.0
                    self._fehlschlaege = 0
            return
        if self.pause > 0:
            self._schlafen(self.pause)

    def versuch(self):
        """Vor einem Versuch aufrufen: zählt und taktet."""
        with self._sperre:
            self.gesamt += 1
        self.warten()

    def fehlschlag(self):
        """Ein abgelehnter Versuch. Nach genug davon wird gesperrt."""
        if self.sperre_nach <= 0 or self.sperre_dauer <= 0:
            return
        with self._sperre:
            self._fehlschlaege += 1
            if self._fehlschlaege >= self.sperre_nach and self._gesperrt_bis <= self._uhr():
                self._gesperrt_bis = self._uhr() + self.sperre_dauer
                self._fehlschlaege = 0
                self.gesperrt += 1

    def erfolg(self):
        """Ein Treffer: Zähler zurück, die Sperre ist damit erledigt."""
        with self._sperre:
            self._fehlschlaege = 0
            self._gesperrt_bis = 0.0
