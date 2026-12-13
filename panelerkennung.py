"""panelerkennung.py - Welches Panel hängt dran? Gemessen, nicht geglaubt.

Das Problem (05.12.2026): In der Konfiguration stand `epd_type: epd2in13_V4`
(einflächig), verbaut war die 3-Farb-Variante. Der Dienst lud den falschen
Treiber, die rote Ebene blieb stehen und der neue Text schrieb sich über den
alten — Text auf Text, unlesbar. Niemand hat es gemerkt, weil die Konfiguration
nie gegen die Hardware geprüft wurde.

Warum hier kein Auslesen der Panel-Kennung steht: gemessen am 05.12.2026 auf
dem Gerät antwortet das Panel auf **keinen** Lesebefehl — `0x2F`, `0x2E`,
`0x2D`, `0x27`, `0x20`, `0x2B` liefern alle `00 00 00 00`, auch ohne Befehl
kommt nur Null. Die MISO-Leitung ist nicht verbunden; das Panel kann sich nicht
vorstellen. Wer trotzdem eine Kennung behauptet, rät.

Was messbar ist: die **Dauer eines Refresh**. Ein dreifarbiges 2,13-Zoll-Panel
braucht rund 18 s je Vollbild, ein einflächiges rund 2 s (gemessen: `Clear()`
18,03 s, `display()` 18,04 s auf dem Gerät). Faktor neun — das ist keine
Schätzung, sondern eine Messung, und sie hängt am Glas, nicht am Treiber: auch
ein falsch geladener Treiber löst einen echten Refresh aus, und die Zeit, die
das Panel dafür braucht, verrät seine Art.

Was damit **nicht** zu trennen ist: die Bildgröße und die Generation innerhalb
derselben Farbklasse (V2/V3/V4 sind alle 122x250 und einflächig). Deshalb gilt:
passt nach der Messung mehr als ein Kandidat, entscheidet **nicht** die
Konfiguration allein, sondern sie darf nur bestätigen. Bleibt es mehrdeutig,
wird **kein** Treiber geladen — dann sagt der Dienst das, statt ein falsches
Bild zu schreiben.
"""

import hashlib
import importlib
import json
import os
import time
from datetime import datetime

HIER = os.path.dirname(os.path.abspath(__file__))
TREIBERVERZEICHNIS = os.path.join(HIER, "resources", "waveshare_epd")
ABLAGE = os.path.join(HIER, "data", "state", "panel.json")

#: Ab dieser Refresh-Dauer gilt ein Panel als dreifarbig. Die Messung lag bei
#: 18 s (dreifarbig) gegen rund 2 s (einflächig); 8 s liegt in der Mitte mit
#: viel Luft nach beiden Seiten.
SCHWELLE_DREIFARBIG_S = 8.0

#: So lange gilt eine gespeicherte Erkennung als gültig. Danach wird neu
#: gemessen - die Messung kostet einen Vollbild-Refresh.
HALTBARKEIT_TAGE = 30

#: Treiber, die nur zum Messen benutzt werden (einflächig, kleinste Bauform).
MESSGERAET = "epd2in13_V4"

#: HAT-EEPROM: Produktzeichenketten, die Waveshare auf neuere HATs schreibt.
#: Nicht geraten: was hier nicht steht, wird nicht zugeordnet.
HAT_PROGRAMME = {
    "2.13inch e-Paper HAT": "epd2in13_V4",
    "2.13inch e-Paper HAT (B)": "epd2in13b_V4",
    "2.13inch e-Paper HAT (C)": "epd2in13b_V4",
}


def _datei_hash(pfad):
    try:
        with open(pfad, "rb") as datei:
            return hashlib.sha256(datei.read()).hexdigest()[:16]
    except OSError:
        return None


def kandidaten(verzeichnis=None):
    """Alle Treiber im Baum mit ihrer Bauart - ohne Hardware anzufassen.

    Die Module setzen ihre Pins im Konstruktor, sprechen aber nicht mit dem
    Panel; das Importieren ist deshalb unbedenklich.
    """
    verzeichnis = verzeichnis or TREIBERVERZEICHNIS
    gefunden = []
    try:
        namen = sorted(n[:-3] for n in os.listdir(verzeichnis)
                       if n.endswith(".py") and n not in ("__init__.py", "epdconfig.py"))
    except OSError:
        return gefunden

    for name in namen:
        try:
            modul = importlib.import_module(f"resources.waveshare_epd.{name}")
            epd = modul.EPD()
            gefunden.append({
                "name": name,
                "dreifarbig": bool(getattr(modul, "DUAL_PLANE", False)),
                "breite": int(getattr(epd, "width", 0) or 0),
                "hoehe": int(getattr(epd, "height", 0) or 0),
            })
        except Exception:
            continue          # ein kaputter Treiber ist kein Kandidat
    return gefunden


def klasse_aus_dauer(dauer_s, schwelle=SCHWELLE_DREIFARBIG_S):
    """Reine Zuordnung: lange Refresh-Zeit heißt dreifarbig."""
    if dauer_s is None:
        return None
    return dauer_s >= schwelle


def waehle(kandidatenliste, dreifarbig, hinweis=None):
    """Welcher Treiber ist es? Rückgabe: (treiber|None, quelle, grund).

    `hinweis` ist die Konfiguration. Sie darf nur **bestätigen**, was die
    Messung schon eingegrenzt hat - nie eine Messung ersetzen.
    """
    passend = [k for k in kandidatenliste if k["dreifarbig"] is dreifarbig]
    if not passend:
        return None, "unklar", ("Kein Treiber im Baum passt zur gemessenen Bauart "
                                f"({'dreifarbig' if dreifarbig else 'einfarbig'}).")
    if len(passend) == 1:
        return passend[0]["name"], "messung", "Genau ein Kandidat für diese Bauart."

    namen = [k["name"] for k in passend]
    if hinweis in namen:
        return hinweis, "messung+hinweis", (
            "Bauart gemessen; zwischen " + ", ".join(namen) +
            f" entscheidet die Konfiguration ({hinweis}). Die Größe ist von hier "
            "aus nicht messbar.")
    return None, "unklar", (
        "Bauart gemessen, aber " + str(len(namen)) + " Treiber passen (" +
        ", ".join(namen) + ") und die Konfiguration nennt keinen davon. "
        "Kein Treiber geladen - lieber kein Bild als ein falsches.")


def messe(dauer_fn=None, timeout=90):
    """Einen echten Refresh auslösen und seine Dauer messen.

    `dauer_fn` ist für Prüfungen ohne Hardware da: eine Funktion, die die
    Dauer zurückgibt. Auf dem Gerät wird der einflächige Treiber geladen und
    ein `Clear()` gemessen - das Panel entscheidet, wie lange es dafür braucht.
    """
    if dauer_fn is not None:
        return dauer_fn()

    modul = importlib.import_module(f"resources.waveshare_epd.{MESSGERAET}")
    epd = modul.EPD()
    try:
        epd.init()
        beginn = time.time()
        epd.Clear()
        dauer = time.time() - beginn
        if dauer > timeout:
            return None
        return round(dauer, 2)
    finally:
        try:
            epd.sleep()
        except Exception:
            pass


def hat_eeprom(pfad="/proc/device-tree/hat"):
    """Was steht im HAT-EEPROM? Ohne EEPROM: None, nicht raten."""
    try:
        with open(os.path.join(pfad, "product"), "rb") as datei:
            produkt = datei.read().decode("utf-8", "replace").strip("\x00").strip()
    except OSError:
        return None
    if not produkt:
        return None
    return {"product": produkt, "treiber": HAT_PROGRAMME.get(produkt)}


def erkenne(hinweis=None, verzeichnis=None, messen=None, ablage=None,
            jetzt=None, haltbarkeit_tage=HALTBARKEIT_TAGE, kandidatenliste=None):
    """Das Panel erkennen. Rückgabe ist ein Bericht, nie eine Ausnahme.

    Felder: treiber, quelle, grund, dreifarbig, dauer_s, kandidaten, stand.
    """
    jetzt = jetzt or datetime.now()
    ablage = ablage or ABLAGE
    bericht = {"treiber": None, "quelle": "unklar", "grund": "",
               "dreifarbig": None, "dauer_s": None,
               "kandidaten": [], "stand": jetzt.isoformat(timespec="seconds")}

    # 1. HAT-EEPROM: die einzige Quelle, die das Panel selbst liefert.
    hat = hat_eeprom()
    if hat and hat.get("treiber"):
        bericht.update(treiber=hat["treiber"], quelle="hat-eeprom",
                       grund=f"HAT-EEPROM nennt '{hat['product']}'.")
        _merken(bericht, ablage)
        return bericht

    # `kandidatenliste` ist fuer Pruefungen ohne Hardware da (spidev/gpiozero
    # fehlen dort); auf dem Geraet wird der Baum gelesen.
    liste = kandidatenliste if kandidatenliste is not None else kandidaten(verzeichnis)
    bericht["kandidaten"] = [k["name"] for k in liste]

    # 2. Gespeicherte Erkennung - nur wenn Treiberdatei unverändert und frisch.
    alt = _erinnerung(ablage, jetzt, haltbarkeit_tage)
    if alt:
        bericht.update(treiber=alt["treiber"], quelle="gespeichert",
                       dreifarbig=alt.get("dreifarbig"), dauer_s=alt.get("dauer_s"),
                       grund="Erkennung aus früherem Lauf, Treiber unverändert "
                             f"(vom {alt.get('stand')}).")
        return bericht

    # 3. Messen: die Refresh-Dauer entscheidet die Bauart.
    try:
        dauer = messen() if messen is not None else _messe_panel()
    except Exception as fehler:      # noqa: BLE001 - Erkennung darf nie werfen
        bericht["grund"] = f"Messung nicht möglich: {str(fehler)[:100]}"
        return bericht
    if dauer is None:
        bericht["grund"] = "Messung ohne Ergebnis (Zeitüberschreitung)."
        return bericht

    dreifarbig = klasse_aus_dauer(dauer)
    bericht["dauer_s"] = dauer
    bericht["dreifarbig"] = dreifarbig
    treiber, quelle, grund = waehle(liste, dreifarbig, hinweis)
    bericht.update(treiber=treiber, quelle=quelle, grund=grund)
    if treiber:
        _merken(bericht, ablage)
    return bericht


def _messe_panel():
    return messe()


def _erinnerung(ablage, jetzt, tage):
    try:
        with open(ablage, encoding="utf-8") as datei:
            daten = json.load(datei)
    except (OSError, ValueError):
        return None
    treiber = daten.get("treiber")
    if not treiber:
        return None
    pfad = os.path.join(TREIBERVERZEICHNIS, f"{treiber}.py")
    if daten.get("treiber_hash") != _datei_hash(pfad):
        return None          # Treiber geändert: neu messen
    try:
        alter = jetzt - datetime.fromisoformat(daten["stand"])
    except (KeyError, ValueError):
        return None
    if alter.days > tage:
        return None
    return daten


def _merken(bericht, ablage):
    daten = dict(bericht)
    daten["treiber_hash"] = _datei_hash(
        os.path.join(TREIBERVERZEICHNIS, f"{bericht['treiber']}.py"))
    try:
        os.makedirs(os.path.dirname(ablage), exist_ok=True)
        seite = ablage + ".neu"
        with open(seite, "w", encoding="utf-8") as datei:
            json.dump(daten, datei, ensure_ascii=False, indent=1)
        os.replace(seite, ablage)
    except OSError:
        pass
