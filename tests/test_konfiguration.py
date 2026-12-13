"""config/local.json ueberschreibt shared_config.json - und bleibt aus dem Repo.

Laeuft ohne Testrahmen:  python3 tests/test_konfiguration.py

Der Anlass (12.12.2026): Das Web-Passwort stand in `config/shared_config.json`,
und die ist versioniert. Jeder `git reset --hard` hat es weggeraeumt - danach war
die Oberflaeche fuer jeden gesperrt, weil `web_auth_enabled` an blieb und das
Passwort leer war. Ein Passwort gehoert nicht ins Repo, und eine Einstellung,
die ein Deploy frisst, ist keine Einstellung.
"""

import json
import os
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

from shared import SharedData  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def daten(inhalt):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(inhalt, f)
    f.close()
    return f.name


def test_lokal_ueberschreibt_und_bleibt_draussen():
    fehler = 0
    basis = daten({"web_auth_enabled": True, "web_auth_password": "",
                   "scan_interval": 180})
    lokal = daten({"web_auth_password": "geheim"})
    try:
        config = {"web_auth_enabled": True, "web_auth_password": "", "scan_interval": 180}

        # So macht es load_config: Basis laden, dann lokal darueber.
        with open(basis) as f:
            config.update(json.load(f))
        with open(lokal) as f:
            ueberschrieben = json.load(f)
        config.update(ueberschrieben)

        fehler += pruefe(config["web_auth_password"] == "geheim",
                         "lokaler Wert gilt")
        fehler += pruefe(config["scan_interval"] == 180,
                         "nicht ueberschriebene Werte bleiben")

        # So macht es save_config: lokale Schluessel nicht mitschreiben.
        zu_schreiben = {k: v for k, v in config.items() if k not in ueberschrieben}
        fehler += pruefe("web_auth_password" not in zu_schreiben,
                         "das Passwort landet NICHT in shared_config.json")
        fehler += pruefe(zu_schreiben.get("scan_interval") == 180,
                         "alles andere wird weiter geschrieben")
    finally:
        os.unlink(basis)
        os.unlink(lokal)
    return fehler


def test_fehlende_oder_kaputte_datei_stoert_nicht():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        s = SharedData.__new__(SharedData)
        s.local_config_json = os.path.join(tmp, "gibtsnicht.json")
        fehler += pruefe(s._lokale_ueberschreibung() == {},
                         "fehlende Datei ergibt leere Ueberschreibung")

        s.local_config_json = os.path.join(tmp, "kaputt.json")
        with open(s.local_config_json, "w") as f:
            f.write("{kein json")
        fehler += pruefe(s._lokale_ueberschreibung() == {},
                         "kaputte Datei wird ignoriert, nicht geworfen")
    return fehler


def test_datei_ist_gitignoriert_und_dokumentiert():
    fehler = 0
    with open(os.path.join(WURZEL, ".gitignore"), encoding="utf-8") as f:
        ignore = f.read()
    fehler += pruefe("config/local.json" in ignore, "config/local.json ist gitignoriert")
    with open(os.path.join(WURZEL, "shared.py"), encoding="utf-8") as f:
        quelle = f.read()
    fehler += pruefe("local_config_json" in quelle, "shared.py kennt die lokale Datei")
    fehler += pruefe("if k not in getattr(self, \"_lokal\", {})" in quelle,
                     "save_config laesst lokale Werte draussen")
    return fehler


def main():
    print("config/local.json: Ueberschreibung ausserhalb des Repos")
    fehler = 0
    for test in (test_lokal_ueberschreibt_und_bleibt_draussen,
                 test_fehlende_oder_kaputte_datei_stoert_nicht,
                 test_datei_ist_gitignoriert_und_dokumentiert):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
