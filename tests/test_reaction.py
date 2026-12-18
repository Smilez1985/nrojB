"""Reaktionsschicht: Vorschläge mit sechs Feldern, Entscheidungen, kein Ausführen.

Laeuft ohne Testrahmen:  python3 tests/test_reaktion.py

Regel aus Design §10b: Der Heiler schlaegt vor, der Mensch entscheidet. Dieses
Modul baut Vorschlaege aus Messungen, fuehrt sie und haelt Entscheidungen fest.
Es enthaelt bewusst KEINEN Ausfuehrungspfad - was hier freigegeben wird, ist
noch nicht getan.
"""

import os
import sys
import tempfile
from datetime import datetime, timedelta

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import reaction  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def smb_befund(severity="high", signing="none", target="192.0.2.10:445"):
    return {"ip": target.split(":")[0], "target": target, "check": "smb",
            "severity": severity, "text": "SMB kann keine Signierung.",
            "measured": {"signing": signing, "dialect": "3.0.2"}}


def test_sechs_pflichtfelder():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    vorschlaege = reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt)
    fehler += pruefe(len(vorschlaege) == 1, f"ein Vorschlag (war: {len(vorschlaege)})")
    v = vorschlaege[0]
    for feld in reaction.PFLICHTFELDER:
        fehler += pruefe(bool(v.get(feld)), f"Feld '{feld}' ist gefuellt")
    fehler += pruefe(v["ziel"] == "192.0.2.10:445", "Ziel nennt Host und Dienst")
    fehler += pruefe("server signing = mandatory" in v["was"],
                     "WAS nennt die genaue Zeile, nicht nur 'haerten'")
    fehler += pruefe("systemctl reload smbd" in v["rueckweg"] + v["was"],
                     "RUECKWEG nennt den Befehl")
    fehler += pruefe(v["zustand"] == "vorgeschlagen", "startet als Vorschlag")
    return fehler


def test_nur_schwere_hoch_wird_vorschlag():
    """Ein fehlender Header ist ein Hinweis, kein Eingriff - daraus darf kein
    Vorschlag werden, sonst erzieht man den Menschen zum Wegklicken."""
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    hinweis = dict(smb_befund(), severity="notice", check="web")
    fehler += pruefe(reaction.aus_pruefer({"befunde": [hinweis]}, jetzt) == [],
                     "Hinweis ergibt keinen Vorschlag")
    moeglich = smb_befund(signing="possible")
    fehler += pruefe(reaction.aus_pruefer({"befunde": [moeglich]}, jetzt) == [],
                     "'Signierung moeglich' ergibt keinen Vorschlag (kein Eingriff)")
    return fehler


def test_ohne_felder_kein_vorschlag():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    unvollstaendig = {"ziel": "h:1", "was": "etwas", "warum": "weil"}
    fehler += pruefe(reaction._vorschlag("h:1", "x", unvollstaendig, jetzt) is None,
                     "fehlende Felder ergeben keinen Vorschlag")
    return fehler


def test_ein_offener_vorschlag_je_problem():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    daten = reaction.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                 reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt), jetzt)
    nochmal = reaction.einarbeiten(daten, reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt), jetzt)
    fehler += pruefe(len(nochmal["vorschlaege"]) == 1, "derselbe Vorschlag kommt nicht doppelt")
    return fehler


def test_sperre_nach_ablehnung():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    daten = reaction.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                 reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt), jetzt)
    kennung = daten["vorschlaege"][0]["id"]
    reaction.entscheiden(daten, kennung, "abgelehnt", "nicht jetzt", jetzt=jetzt)

    # einen Tag spaeter: derselbe Vorschlag darf nicht wiederkommen
    spaeter = jetzt + timedelta(days=1)
    neu = reaction.aus_pruefer({"befunde": [smb_befund()]}, spaeter)
    daten2 = reaction.einarbeiten(daten, neu, spaeter)
    fehler += pruefe(daten2["vorschlaege"] == [], "nach Ablehnung gilt Sperrzeit")

    # nach Ablauf der Sperre darf er wieder kommen
    viel_spaeter = jetzt + timedelta(days=reaction.SPERRE_NACH_ABLEHNUNG_TAGE + 1)
    daten3 = reaction.einarbeiten(daten, reaction.aus_pruefer({"befunde": [smb_befund()]}, viel_spaeter), viel_spaeter)
    fehler += pruefe(len(daten3["vorschlaege"]) == 1, "nach der Sperre darf er wieder kommen")
    return fehler


def test_verfall_ist_keine_zustimmung():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    daten = reaction.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                 reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt), jetzt)
    spaeter = jetzt + timedelta(days=reaction.GUELTIG_TAGE + 1)
    daten2 = reaction.einarbeiten(daten, [], spaeter)
    fehler += pruefe(daten2["vorschlaege"] == [],
                     "unbeantworteter Vorschlag verfaellt, statt zu gelten")
    return fehler


def test_entscheidungen_werden_festgehalten():
    fehler = 0
    jetzt = datetime(2026, 12, 12, 22, 0)
    daten = reaction.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                 reaction.aus_pruefer({"befunde": [smb_befund()]}, jetzt), jetzt)
    kennung = daten["vorschlaege"][0]["id"]
    reaction.entscheiden(daten, kennung, "freigegeben", "mach es, aber sichern", jetzt=jetzt)
    fehler += pruefe(daten["vorschlaege"][0]["zustand"] == "freigegeben", "Zustand ist freigegeben")
    eintrag = daten["entscheidungen"][-1]
    fehler += pruefe(eintrag["entscheidung"] == "freigegeben", "Entscheidung liegt im Protokoll")
    fehler += pruefe(eintrag["begruendung"] == "mach es, aber sichern",
                     "Begruendung des Menschen wird mitgeschrieben")

    for falsch in ("erledigt", "ausgefuehrt", "ja"):
        try:
            reaction.entscheiden(daten, kennung, falsch)
            fehler += pruefe(False, f"'{falsch}' haette abgelehnt werden muessen")
        except ValueError:
            fehler += pruefe(True, f"'{falsch}' ist keine erlaubte Entscheidung")

    try:
        reaction.entscheiden(daten, "gibtsnicht", "freigegeben")
        fehler += pruefe(False, "unbekannte Kennung haette scheitern muessen")
    except KeyError:
        fehler += pruefe(True, "unbekannte Kennung scheitert")
    return fehler


def test_kein_ausfuehrungspfad():
    """Die Kernregel: dieses Modul darf nichts ausfuehren koennen."""
    fehler = 0
    with open(os.path.join(WURZEL, "reaction.py"), encoding="utf-8") as datei:
        quelle = datei.read()
    for verboten in ("subprocess", "os.system", "os.exec", "popen", "socket"):
        fehler += pruefe(verboten not in quelle, f"kein '{verboten}' in reaction.py")
    fehler += pruefe("ausfuehren(" not in quelle, "keine Ausfuehrungsfunktion")
    return fehler


def test_ablage_rundlauf():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        pfad = os.path.join(tmp, "reaction.json")
        daten = reaction.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                     reaction.aus_pruefer({"befunde": [smb_befund()]}), datetime(2026, 12, 12, 22, 0))
        reaction.speichern(daten, pfad)
        gelesen = reaction.laden(pfad)
        fehler += pruefe(len(gelesen["vorschlaege"]) == 1, "Rundlauf ueber die Datei")
        fehler += pruefe(not os.path.exists(pfad + ".neu"), "keine Zwischendatei liegen geblieben")
        fehler += pruefe(reaction.laden(os.path.join(tmp, "gibtsnicht.json"))["vorschlaege"] == [],
                         "fehlende Datei ergibt leeren Bestand")
    return fehler


def test_echter_prueferstand_wird_zum_vorschlag():
    """Was checker.py liefert, muss reaction lesen koennen - dasselbe Schema."""
    fehler = 0
    import checker

    class Ersatz:
        def smb(self, host, port=445, timeout=4):
            return {"host": host, "port": port, "reachable": True, "error": "",
                    "security_mode": 0, "signing": "none", "dialect": "3.0.2"}

    def einsetzen(quelle):
        checker.smbcheck.probe = quelle.smb

    alter_probe = checker.smbcheck.probe
    einsetzen(Ersatz())
    try:
        stand = checker.sammle([{"IPs": "192.0.2.10", "Alive": "1", "Ports": "445"}], timeout=1)
    finally:
        checker.smbcheck.probe = alter_probe
    vorschlaege = reaction.aus_pruefer(stand, datetime(2026, 12, 12, 22, 0))
    fehler += pruefe(len(vorschlaege) == 1,
                     f"ein Vorschlag aus dem echten Stand (war: {len(vorschlaege)})")
    if vorschlaege:
        fehler += pruefe(vorschlaege[0]["ziel"] == "192.0.2.10:445",
                         "Ziel ist der Pruefer-Ziel-String")
    return fehler


def main():
    print("Reaktionsschicht: Vorschlaege, Entscheidungen, kein Ausfuehren")
    fehler = 0
    for test in (test_sechs_pflichtfelder, test_nur_schwere_hoch_wird_vorschlag,
                 test_ohne_felder_kein_vorschlag, test_ein_offener_vorschlag_je_problem,
                 test_sperre_nach_ablehnung, test_verfall_ist_keine_zustimmung,
                 test_entscheidungen_werden_festgehalten, test_kein_ausfuehrungspfad,
                 test_ablage_rundlauf, test_echter_prueferstand_wird_zum_vorschlag):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
