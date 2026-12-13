"""Ablaufsteuerung des Orchestrators: Reihenfolge, Gleichzeitigkeit, Instanzen.

Läuft ohne Testrahmen: python3 tests/test_orchestrator.py

Das ist der Test, der heute gefehlt hat. Drei Fehler wären damit sofort
aufgefallen, statt erst auf dem Gerät:

  1. Zeilen (dicts) als Schlüssel an den Pool  -> TypeError
  2. der Aktionskopie fehlten action_name/port/b_parent_action -> AttributeError
  3. ein Host, der abstürzt, riss den ganzen Lauf mit

Die Methoden sind die echten aus orchestrator.py. Nur der Hantier-Teil ist
ersetzt: `init_shared` wird vor dem Import durch einen Platzhalter getauscht
(sonst baut es ein SharedData mit Bildern und Verzeichnissen), und
`execute_action` zeichnet auf, statt zu arbeiten.
"""

import os
import sys
import threading
import time
import types

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

# Vor dem Import von orchestrator: init_shared baut beim Import ein SharedData().
_platzhalter = types.ModuleType("init_shared")
_platzhalter.shared_data = None
sys.modules["init_shared"] = _platzhalter

import orchestrator as orch  # noqa: E402
from parallel import HostPool  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class FakeAktion:
    """Steht für eine geladene Aktion - Klasse im Testmodul, damit importlib sie
    unter ihrem echten Namen wiederfindet."""

    def __init__(self, shared_data):
        self.shared_data = shared_data


def aktion(name, port=445, eltern=None):
    neu = FakeAktion(None)
    neu.action_name = name
    neu.port = port
    neu.b_parent_action = eltern
    return neu


class Verdrahtung(orch.Orchestrator):
    """Ein echter Orchestrator - nur ohne seinen Konstruktor.

    Der Konstruktor laedt die Aktionsliste, das Gedaechtnis und den Scanner; hier
    werden stattdessen die noetigen Felder gesetzt. Die geprueften Methoden sind
    damit die des Orchestrators selbst, keine Nachbauten.
    """

    def __init__(self, actions, anzahl=2):
        self.actions = actions
        self.host_pool = HostPool(anzahl)
        self.shared_data = types.SimpleNamespace(bjornorch_status="", orchestrator_should_exit=False)
        self.semaphore = threading.Semaphore(4)
        self.aufrufe = []       # (Aktionsname, IP, id(Instanz))
        self.sperre = threading.Lock()

    def execute_action(self, action, ip, ports, row, action_key, current_data):
        with self.sperre:
            self.aufrufe.append((action.action_name, ip, id(action)))
        time.sleep(0.08)
        return not getattr(action, "soll_scheitern", False)


def test_neue_aktion():
    print("neue_aktion kopiert, was load_action setzt")
    v = Verdrahtung([])
    alt = aktion("SMBBruteforce", 445, None)
    neu = v.neue_aktion(alt)

    fehler = 0
    fehler += pruefe(neu is not alt, "es ist eine neue Instanz")
    fehler += pruefe(neu.action_name == "SMBBruteforce", "action_name uebernommen")
    fehler += pruefe(neu.port == 445, "port uebernommen")
    fehler += pruefe(neu.b_parent_action is None, "b_parent_action uebernommen")
    fehler += pruefe(neu.shared_data is v.shared_data, "shared_data gesetzt")
    return fehler


def test_host_aktion_mit_kind():
    print("host_aktion: Aktion und Kindaktion, je eine eigene Instanz")
    eltern = aktion("SMBBruteforce")
    kind = aktion("StealFilesSMB", 445, "SMBBruteforce")
    v = Verdrahtung([eltern, kind])
    zeile = {"IPs": "10.0.0.1", "Alive": "1", "Ports": "445;"}

    ergebnis = v.host_aktion(eltern, zeile, [zeile])

    namen = [a[0] for a in v.aufrufe]
    instanzen = {a[2] for a in v.aufrufe}
    fehler = 0
    fehler += pruefe(ergebnis is True, "Erfolg gemeldet")
    fehler += pruefe(namen == ["SMBBruteforce", "StealFilesSMB"], f"Reihenfolge {namen}")
    fehler += pruefe(len(instanzen) == 2, "zwei getrennte Instanzen")
    return fehler


def test_parallel():
    print("process_alive_ips: zwei Hosts gleichzeitig, tote uebersprungen")
    aktion1 = aktion("SMBBruteforce")
    v = Verdrahtung([aktion1], anzahl=2)
    daten = [
        {"IPs": "10.0.0.1", "Alive": "1", "Ports": "445;"},
        {"IPs": "10.0.0.2", "Alive": "1", "Ports": "445;"},
        {"IPs": "10.0.0.3", "Alive": "0", "Ports": "445;"},
    ]

    ergebnis = v.process_alive_ips(daten)

    ips = sorted({a[1] for a in v.aufrufe})
    instanzen = {a[2] for a in v.aufrufe}
    fehler = 0
    fehler += pruefe(ergebnis is True, "Lauf meldet Erfolg")
    fehler += pruefe(ips == ["10.0.0.1", "10.0.0.2"], f"nur lebende Hosts {ips}")
    fehler += pruefe(v.host_pool.hoechstgleich == 2,
                     f"zwei gleichzeitig (war {v.host_pool.hoechstgleich})")
    fehler += pruefe(len(instanzen) == 2, "je Host eine eigene Instanz")
    fehler += pruefe(v.shared_data.bjornorch_status == "SMBBruteforce", "Status gesetzt")
    return fehler


def test_fehler_eines_hosts():
    print("Ein abstuerzender Host reisst die anderen nicht mit")
    aktion1 = aktion("SMBBruteforce")
    v = Verdrahtung([aktion1], anzahl=2)

    def kaputt(action, ip, ports, row, action_key, current_data):
        v.aufrufe.append((action.action_name, ip, id(action)))
        if ip == "10.0.0.2":
            raise RuntimeError("Verbindung weg")
        return True

    v.execute_action = kaputt
    daten = [
        {"IPs": "10.0.0.1", "Alive": "1", "Ports": "445;"},
        {"IPs": "10.0.0.2", "Alive": "1", "Ports": "445;"},
    ]

    try:
        v.process_alive_ips(daten)
        durchgelaufen = True
    except Exception as fehler:
        durchgelaufen = False
        print(f"     Ausnahme entkam: {fehler}")

    ips = {a[1] for a in v.aufrufe}
    fehler = 0
    fehler += pruefe(durchgelaufen, "der Lauf endet geordnet")
    fehler += pruefe(ips == {"10.0.0.1", "10.0.0.2"}, "beide Hosts wurden versucht")
    return fehler


def test_leere_liste():
    print("Keine lebenden Hosts")
    v = Verdrahtung([aktion("SMBBruteforce")], anzahl=2)
    ergebnis = v.process_alive_ips([{"IPs": "10.0.0.9", "Alive": "0", "Ports": "445;"}])
    return pruefe(ergebnis is False and not v.aufrufe, "nichts getan, nichts kaputt")


def test_angriffswaffe_aus():
    print("Angriffswerkzeug ist ohne Freigabe aus")
    liste = [
        {"b_class": "NetworkScanner", "b_module": "scanning"},
        {"b_class": "NmapVulnScanner", "b_module": "nmap_vuln_scanner"},
        {"b_class": "SMBBruteforce", "b_module": "smb_connector"},
        {"b_class": "StealFilesSMB", "b_module": "steal_files_smb"},
        {"b_class": "ZombifySSH", "b_module": "zombify_ssh"},
    ]
    erlaubt, uebersprungen = orch.filtere_aktionen(liste, angriff_erlaubt=False)
    namen = [e["b_class"] for e in erlaubt]

    fehler = 0
    fehler += pruefe(namen == ["NetworkScanner", "NmapVulnScanner"],
                     f"nur Scannen bleibt: {namen}")
    fehler += pruefe(sorted(uebersprungen) == ["SMBBruteforce", "StealFilesSMB", "ZombifySSH"],
                     f"drei uebersprungen: {sorted(uebersprungen)}")

    erlaubt, uebersprungen = orch.filtere_aktionen(liste, angriff_erlaubt=True)
    fehler += pruefe(len(erlaubt) == 5 and not uebersprungen,
                     "mit Freigabe laeuft alles")

    return fehler


def test_schalter():
    print("Der Schalter: fehlt er, ist er aus")
    faelle = [
        ({}, False, "leere Konfiguration"),
        ({"attack_actions_enabled": False}, False, "ausdrueckliches false"),
        ({"attack_actions_enabled": "false"}, False, "Text false"),
        ({"attack_actions_enabled": "nein"}, False, "Text nein"),
        ({"attack_actions_enabled": 0}, False, "0"),
        ({"attack_actions_enabled": "vielleicht"}, False, "Unsinn"),
        ({"attack_actions_enabled": True}, True, "ausdrueckliches true"),
        ({"attack_actions_enabled": "true"}, True, "Text true"),
        ({"attack_actions_enabled": "ja"}, True, "Text ja"),
        ({"attack_actions_enabled": 1}, True, "1"),
    ]
    fehler = 0
    for konfig, erwartet, name in faelle:
        ist = orch.angriff_erlaubt(konfig)
        fehler += pruefe(ist is erwartet, f"{name}: {ist}")
    return fehler


def haupt():
    fehler = (test_neue_aktion() + test_host_aktion_mit_kind() + test_parallel() +
              test_fehler_eines_hosts() + test_leere_liste() + test_angriffswaffe_aus() + test_schalter())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
