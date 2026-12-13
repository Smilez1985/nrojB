"""Selbstschutz: eigene Beute darf nicht erneut gestohlen werden.

Läuft ohne Testrahmen: python3 tests/test_selbstschutz.py
Rückgabewert 0 = alles gut, 1 = Befund.

Der Test ruft die echte Funktion der Aktion auf, mit einem echten Dateibaum
(RDP) beziehungsweise einer nachgebauten Verbindung (SMB). Er rechnet die
Filterlogik nicht nach.
"""

import os
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

from utils import ist_loot_pfad  # noqa: E402
from actions.steal_files_rdp import StealFilesRDP  # noqa: E402
from actions.steal_files_smb import StealFilesSMB  # noqa: E402


class Attrappe:
    """Minimaler shared_data-Ersatz: nur, was die Filter brauchen."""

    def __init__(self):
        self.steal_file_extensions = ['.csv', '.txt']
        self.steal_file_names = ['ssh.csv', 'hack.txt']
        self.orchestrator_should_exit = False
        self.logger = self

    def info(self, *_):
        pass

    def error(self, *_):
        pass

    def warning(self, *_):
        pass

    def success(self, *_):
        pass


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def test_pfad():
    fehler = 0
    print("ist_loot_pfad")
    fehler += pruefe(ist_loot_pfad('/srv/data_stolen/192.0.2.1/ssh.csv'),
                     "Beute-Pfad erkannt")
    fehler += pruefe(ist_loot_pfad('C:\\loot\\data_stolen\\ssh.csv'),
                     "Windows-Trenner erkannt")
    fehler += pruefe(not ist_loot_pfad('/srv/export/ssh.csv'),
                     "normale Datei nicht beanstandet")
    fehler += pruefe(not ist_loot_pfad('/srv/data_stolen_backup/ssh.csv'),
                     "aehnlicher Name ist kein Treffer")
    return fehler


def test_rdp():
    print("RDP: find_files auf echtem Baum")
    with tempfile.TemporaryDirectory() as wurzel:
        os.makedirs(os.path.join(wurzel, 'data_stolen', '192.0.2.9'))
        os.makedirs(os.path.join(wurzel, 'export'))
        with open(os.path.join(wurzel, 'data_stolen', '192.0.2.9', 'ssh.csv'), 'w') as datei:
            datei.write('user,pass\n')
        with open(os.path.join(wurzel, 'export', 'ssh.csv'), 'w') as datei:
            datei.write('a,b\n')
        with open(os.path.join(wurzel, 'export', 'notiz.pdf'), 'w') as datei:
            datei.write('kein Treffer\n')

        aktion = StealFilesRDP(Attrappe())
        gefunden = aktion.find_files(None, wurzel)

    namen = sorted(os.path.relpath(p, wurzel) for p in gefunden)
    fehler = 0
    fehler += pruefe('export/ssh.csv' in namen, "echte Datei gefunden")
    fehler += pruefe(not any('data_stolen' in n for n in namen),
                     "eigene Beute uebersprungen")
    fehler += pruefe(not any(n.endswith('.pdf') for n in namen),
                     "nicht passende Endung uebersprungen")
    print(f"     gefunden: {namen}")
    return fehler


class SmbDatei:
    def __init__(self, name, verzeichnis=False):
        self.filename = name
        self.isDirectory = verzeichnis


class SmbVerbindung:
    """Liefert einen festen Verzeichnisinhalt."""

    def __init__(self, inhalt):
        self.inhalt = inhalt

    def listPath(self, _share, pfad):
        return self.inhalt.get(pfad, [])


def test_smb():
    print("SMB: find_files mit nachgebauter Verbindung")
    verbindung = SmbVerbindung({
        '/': [SmbDatei('data_stolen', verzeichnis=True), SmbDatei('export', verzeichnis=True)],
        '/data_stolen': [SmbDatei('ssh.csv')],
        '/export': [SmbDatei('ssh.csv')],
    })
    aktion = StealFilesSMB(Attrappe())
    gefunden = aktion.find_files(verbindung, 'share', '/')

    fehler = 0
    fehler += pruefe(any(p.endswith('/export/ssh.csv') for p in gefunden),
                     "echte Datei gefunden")
    fehler += pruefe(not any('data_stolen' in p for p in gefunden),
                     "eigene Beute uebersprungen")
    print(f"     gefunden: {gefunden}")
    return fehler


def haupt():
    fehler = test_pfad() + test_rdp() + test_smb()
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
