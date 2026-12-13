"""reaktion.py - Aus Befunden werden Vorschläge. Ausgeführt wird hier nichts.

Der Heiler dieser Fork ist ein Vorschlagsgenerator, kein Automat (Design §10b):
Jede Änderung wird zuerst vorgeschlagen, und der Vorschlag ist erst ausführbar,
nachdem ein Mensch ja gesagt hat. Dieses Modul deckt die erste Hälfte ab - es
erzeugt Vorschläge aus dem, was gemessen wurde, hält sie und schreibt
Entscheidungen fest. Ein Ausführungspfad existiert hier bewusst nicht.

Was ein Vorschlag nennen muss, bevor jemand zustimmen kann (Design §10b):
    ziel     welcher Host, welcher Dienst
    was      die genaue Handlung mit Parametern, so wie sie liefe
    warum    der Beleg mit Datum der Messung
    wirkung  was sich danach für den Nutzer ändert
    rueckweg wie man es zurücknimmt
    risiko   was passiert, wenn es schiefgeht

Fehlt eines davon, wird der Vorschlag nicht gebaut - ein Vorschlag ohne diese
sechs ist ein Wunsch, und Wünsche führt niemand aus.
"""

import hashlib
import json
import os
from datetime import datetime, timedelta

HIER = os.path.dirname(os.path.abspath(__file__))
ABLAGE = os.path.join(HIER, "data", "state", "reaktion.json")

#: So lange ist ein unbeantworteter Vorschlag gültig. Danach ist sein Beleg
#: veraltet und Schweigen zählt nicht mehr als Zustimmung.
GUELTIG_TAGE = 7

#: Nach einer Ablehnung so lange Ruhe für dasselbe Ziel und dasselbe Problem.
SPERRE_NACH_ABLEHNUNG_TAGE = 14

PFLICHTFELDER = ("ziel", "was", "warum", "wirkung", "rueckweg", "risiko")


def _jetzt(jetzt=None):
    return jetzt or datetime.now()


def kennung(ziel, problem):
    """Stabile Kennung je (Ziel, Problem) - damit derselbe Vorschlag nicht
    unter neuem Namen wiederkommt."""
    roh = f"{ziel}|{problem}".encode("utf-8")
    return hashlib.sha256(roh).hexdigest()[:12]


def _vorschlag(ziel, problem, felder, jetzt):
    """Einen Vorschlag bauen - oder None, wenn ein Pflichtfeld fehlt."""
    for feld in PFLICHTFELDER:
        wert = (felder or {}).get(feld)
        if not isinstance(wert, str) or not wert.strip():
            return None
    vorschlag = {"id": kennung(ziel, problem), "problem": problem,
                 "stand": jetzt.isoformat(timespec="seconds"),
                 "faellig": (jetzt + timedelta(days=GUELTIG_TAGE)).isoformat(timespec="seconds"),
                 "zustand": "vorgeschlagen"}
    vorschlag.update({feld: felder[feld].strip() for feld in PFLICHTFELDER})
    return vorschlag


# -- Quellen: was wurde gemessen? -------------------------------------------

def aus_pruefer(pruefer_stand, jetzt=None):
    """Aus Prüfergebnissen Vorschläge machen.

    Nur Befunde der Stufe "hoch" werden zu Vorschlägen. Ein fehlender
    Sicherheits-Header ist ein Hinweis, keine Handlung - wer daraus einen
    Vorschlag macht, erzieht den Menschen zum Wegklicken.
    """
    jetzt = _jetzt(jetzt)
    vorschlaege = []
    for befund in (pruefer_stand or {}).get("befunde") or []:
        if befund.get("schwere") != "hoch":
            continue
        ziel = befund.get("ziel") or befund.get("ip") or "?"
        problem = f"pruefer:{befund.get('pruefung')}"
        felder = felder_fuer(problem, ziel, befund)
        vorschlag = _vorschlag(ziel, problem, felder, jetzt)
        if vorschlag:
            vorschlaege.append(vorschlag)
    return vorschlaege


def aus_portstand(zeilen, jetzt=None):
    """Ein Port, der seit dem letzten Lauf nicht mehr antwortet, ist allein
    kein Problem - er kann gewollt zu sein. Deshalb entsteht daraus kein
    Vorschlag, sondern nur ein Hinweis im Bericht. Bleibt bewusst leer."""
    return []


def felder_fuer(problem, ziel, befund):
    """Die sechs Felder je Problemart. Was hier fehlt, wird nicht vorgeschlagen.

    Bewusst konservativ: Solange wir keine geprüfte Handlungsanweisung haben,
    gibt es keinen Vorschlag. Lieber kein Vorschlag als ein geratener.
    """
    gemessen = (befund or {}).get("gemessen") or {}
    if problem == "pruefer:smb":
        signierung = gemessen.get("signierung")
        if signierung != "keine":
            return None            # "moeglich" ist ein Hinweis, kein Eingriff
        host = ziel.split(":")[0]
        return {
            "ziel": ziel,
            "was": ("Signierung für SMB verpflichtend setzen. Auf dem Ziel: "
                    "in /etc/samba/smb.conf unter [global] die Zeile "
                    "'server signing = mandatory' ergänzen und 'systemctl reload smbd' "
                    "ausführen. Vorher Sicherung der Datei anlegen."),
            "warum": ("SMB-Aushandlung am " + str((befund or {}).get("stand") or "unbekannt") +
                      " ergab: der Dienst kann keine Signierung. Anmeldungen an "
                      "dieser Freigabe lassen sich im Netz abfangen und weiterverwenden."),
            "wirkung": ("Nach dem Neuladen verlangt der Dienst Signierung. Geräte, die "
                        "keine aushandeln (ältere NAS, manche Drucker), können danach "
                        "nicht mehr auf Freigaben zugreifen."),
            "rueckweg": ("Sicherung zurückspielen und 'systemctl reload smbd'. Kein "
                         "Neustart nötig, Wirkung sofort."),
            "risiko": ("Bricht Clients ohne Signierung aus. Nur auf eigenen Geräten "
                       "ausführen; auf " + host + " vorher prüfen, welche Geräte die "
                       "Freigabe nutzen."),
        }
    return None


# -- Ablage und Entscheidungen ---------------------------------------------

def laden(pfad=None):
    pfad = pfad or ABLAGE
    try:
        with open(pfad, encoding="utf-8") as datei:
            daten = json.load(datei)
    except (OSError, ValueError):
        return {"stand": None, "vorschlaege": [], "entscheidungen": []}
    daten.setdefault("vorschlaege", [])
    daten.setdefault("entscheidungen", [])
    return daten


def speichern(daten, pfad=None):
    pfad = pfad or ABLAGE
    os.makedirs(os.path.dirname(pfad), exist_ok=True)
    daten["stand"] = datetime.now().isoformat(timespec="seconds")
    seite = pfad + ".neu"
    with open(seite, "w", encoding="utf-8") as datei:
        json.dump(daten, datei, ensure_ascii=False, indent=1)
    os.replace(seite, pfad)
    return pfad


def einarbeiten(daten, neue, jetzt=None):
    """Neue Vorschläge in den Bestand legen. Regeln aus Design §10b:
    ein offener Vorschlag je Ziel+Problem, Sperrzeit nach Ablehnung,
    abgelaufene Vorschläge fallen raus. Gibt den neuen Bestand zurück."""
    jetzt = _jetzt(jetzt)
    vorhanden = daten.get("vorschlaege") or []
    abgelehnt = {}
    for entscheidung in daten.get("entscheidungen") or []:
        if entscheidung.get("entscheidung") != "abgelehnt":
            continue
        try:
            wann = datetime.fromisoformat(entscheidung["wann"])
        except (KeyError, ValueError):
            continue
        abgelehnt[entscheidung.get("id")] = wann

    def offen(vorschlag):
        try:
            return datetime.fromisoformat(vorschlag.get("faellig", "")) > jetzt
        except ValueError:
            return False

    behalten = [v for v in vorhanden if offen(v) and v.get("zustand") == "vorgeschlagen"]
    bekannt = {v["id"] for v in behalten}

    for vorschlag in neue:
        if vorschlag["id"] in bekannt:
            continue
        wann = abgelehnt.get(vorschlag["id"])
        if wann and (jetzt - wann) < timedelta(days=SPERRE_NACH_ABLEHNUNG_TAGE):
            continue
        behalten.append(vorschlag)
        bekannt.add(vorschlag["id"])

    daten["vorschlaege"] = sorted(behalten, key=lambda v: v.get("stand", ""), reverse=True)
    return daten


def entscheiden(daten, kennung_, entscheidung, begruendung="", durch="mensch", jetzt=None):
    """Eine Entscheidung festhalten. Hier wird NICHTS ausgeführt.

    Erlaubte Entscheidungen: "freigegeben", "abgelehnt", "rueckfrage".
    Ein freigegebener Vorschlag wird als solcher markiert; wer ihn ausführt, ist
    ein eigener Schritt (noch nicht gebaut, Design §10b).
    """
    jetzt = _jetzt(jetzt)
    if entscheidung not in ("freigegeben", "abgelehnt", "rueckfrage"):
        raise ValueError(f"unbekannte Entscheidung: {entscheidung}")

    treffer = None
    for vorschlag in daten.get("vorschlaege") or []:
        if vorschlag.get("id") == kennung_:
            treffer = vorschlag
            break
    if treffer is None:
        raise KeyError(f"kein Vorschlag mit Kennung {kennung_}")

    if entscheidung != "rueckfrage":
        treffer["zustand"] = entscheidung
    daten.setdefault("entscheidungen", []).append({
        "id": kennung_, "entscheidung": entscheidung,
        "wann": jetzt.isoformat(timespec="seconds"),
        "durch": durch, "begruendung": (begruendung or "").strip(),
    })
    return treffer


def sammle(pruefer_stand=None, jetzt=None):
    """Den kompletten Lauf: Quellen lesen, Vorschläge bauen, einarbeiten."""
    jetzt = _jetzt(jetzt)
    neu = aus_pruefer(pruefer_stand, jetzt)
    return einarbeiten(laden(), neu, jetzt)
