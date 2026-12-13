"""advisor.py - Befunde einordnen und eine Handlung dazu nennen.

Der Zähler auf der Anzeige zählt Datenbank-Treffer. Hier wird daraus eine
Aussage: welches Produkt, wie scharf ist die Version, liegt die Version im
betroffenen Bereich — und was tut man dagegen.

Stufen (Design Abschnitt 9):
    verworfen  - kann auf diesem Dienst nicht auftreten, oder die Version liegt
                 nachweislich außerhalb des betroffenen Bereichs
    ungeprüft  - der Fingerabdruck trägt keine exakte Version; ein Vergleich ist
                 nicht möglich
    bedingt    - die CVE braucht eine benannte Vorbedingung
    bestätigt  - exakte Version, innerhalb des betroffenen Bereichs laut NVD

Der betroffene Bereich kommt aus der NVD und wird je CVE einmal geholt und
zwischengespeichert (data/state/cve_meta.json). Ohne Netz bleibt es bei
"ungeprüft" — es wird nichts angenommen.

Aufruf:
    python3 advisor.py <vuln_scan.txt> [weitere...]     # mit NVD-Abruf
    python3 advisor.py --offline <datei>                # ohne Netz
"""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

HIER = os.path.dirname(os.path.abspath(__file__))
KATALOG = os.path.join(HIER, "advice.json")
CACHE = os.path.join(HIER, "data", "state", "cve_meta.json")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
# Ein Index JE PRODUKT statt je CVE: eine Anfrage liefert alle CVEs eines
# Produkts samt Versionsbereichen (dnsmasq: 39 CVEs in 40 kB).
NVD_PRODUKT_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString="
# NVD erlaubt ohne Schlüssel 5 Anfragen je 30 Sekunden.
NVD_ABSTAND = 6.5
# So viele Befunde je Host werden beurteilt und angezeigt - mehr sieht
# niemand an, und jede Beurteilung kostet eine NVD-Anfrage.
ANZAHL_JE_PRODUKT = 5


@dataclass
class Befund:
    """Ein CVE, eingeordnet. Getippt, damit weder Leser noch Prüfer raten müssen."""
    cve: str
    score: float | None
    produkt: str | None
    dienst: str
    stufe: str
    grund: str
    version: str | None = None
    port: int | None = None

    def wert(self) -> float:
        return self.score or 0.0


def lade_katalog(pfad=KATALOG):
    with open(pfad, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------- NVD --
def _cache_laden():
    try:
        with open(CACHE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _cache_speichern(daten):
    os.makedirs(os.path.dirname(CACHE), exist_ok=True)
    temp = CACHE + ".tmp"
    with open(temp, "w", encoding="utf-8") as fh:
        json.dump(daten, fh, ensure_ascii=False, indent=1)
    os.replace(temp, CACHE)


def _cpe_zu_produkt(criteria):
    """cpe:2.3:a:thekelleys:dnsmasq:*:... -> ('a', 'dnsmasq')"""
    teile = criteria.split(":")
    if len(teile) < 5:
        return None, None
    return teile[2], teile[4]


def hole_produkt(cpe, cache):
    """Alle CVEs eines Produkts samt Versionsbereichen holen (ein Aufruf).

    Rückgabe: {cve: [bereich, ...]} und ein Zeitstempel. Der Index wird eine
    Woche benutzt; danach neu, damit neue CVEs ankommen.
    """
    schluessel = f"produkt::{cpe}"
    eintrag = cache.get(schluessel)
    if eintrag and time.time() - eintrag.get("geholt_ts", 0) < 7 * 24 * 3600:
        return eintrag.get("cves", {})

    daten = {"cves": {}, "geholt_ts": time.time(), "geholt": time.strftime("%Y-%m-%dT%H:%M:%S")}
    versuch = 0
    while versuch < 3:
        try:
            with urllib.request.urlopen(NVD_PRODUKT_URL + cpe + "&resultsPerPage=2000", timeout=60) as antwort:
                roh = json.loads(antwort.read().decode())
            break
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and versuch < 2:
                versuch += 1
                time.sleep(10 * versuch)
                continue
            daten["fehler"] = f"HTTP {exc.code}"
            roh = None
            break
        except Exception as exc:
            daten["fehler"] = str(exc)[:120]
            roh = None
            break
    else:
        roh = None

    if roh:
        for eintrag_cve in roh.get("vulnerabilities", []):
            cve_daten = eintrag_cve.get("cve", {})
            kennung = cve_daten.get("id")
            if not kennung:
                continue
            bereiche = []
            for conf in cve_daten.get("configurations", []):
                for node in conf.get("nodes", []):
                    for treffer in node.get("cpeMatch", []):
                        if not treffer.get("vulnerable", True):
                            continue
                        # Produkt je Bereich mitschreiben: dieselbe CVE nennt oft
                        # auch Fremdprodukte (redhat:enterprise_linux) ohne Grenzen.
                        # Ohne diese Angabe gilt ein solcher Bereich fuer alles.
                        _teil, _produkt = _cpe_zu_produkt(treffer.get("criteria", ""))
                        bereiche.append({
                            "produkt": _produkt,
                            "start": treffer.get("versionStartIncluding") or treffer.get("versionStartExcluding"),
                            "start_inkl": bool(treffer.get("versionStartIncluding")),
                            "ende": treffer.get("versionEndIncluding") or treffer.get("versionEndExcluding"),
                            "ende_inkl": bool(treffer.get("versionEndIncluding")),
                        })
            if bereiche:
                daten["cves"][kennung] = bereiche
        daten["anzahl"] = roh.get("totalResults")

    cache[schluessel] = daten
    _cache_speichern(cache)
    return daten["cves"]


def hole_nvd(cve, cache):
    """Betroffene Bereiche einer CVE holen, mit Zwischenspeicher.

    Gibt {"produkte": [...], "fehler": ...} zurück. Ein Fehler ist kein Abbruch:
    dann bleibt der Befund "ungeprüft".
    """
    if cve in cache:
        return cache[cve]

    letzte = cache.get("_zuletzt_geholt")
    if isinstance(letzte, (int, float)):
        warte = NVD_ABSTAND - (time.time() - letzte)
        if warte > 0:
            time.sleep(warte)

    daten = {"produkte": [], "geholt": time.strftime("%Y-%m-%dT%H:%M:%S")}
    roh = None
    for versuch in range(3):
        try:
            with urllib.request.urlopen(NVD_URL + cve, timeout=30) as antwort:
                roh = json.loads(antwort.read().decode())
            break
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and versuch < 2:
                time.sleep(10 * (versuch + 1))
                continue
            daten["fehler"] = f"HTTP {exc.code}"
            break
        except Exception as exc:
            daten["fehler"] = str(exc)[:120]
            break

    if roh:
        for eintrag in roh.get("vulnerabilities", []):
            for conf in eintrag.get("cve", {}).get("configurations", []):
                for node in conf.get("nodes", []):
                    for treffer in node.get("cpeMatch", []):
                        if not treffer.get("vulnerable", True):
                            continue
                        teil, produkt = _cpe_zu_produkt(treffer.get("criteria", ""))
                        if not produkt or produkt == "*":
                            continue
                        daten["produkte"].append({
                            "teil": teil,
                            "produkt": produkt,
                            "start": treffer.get("versionStartIncluding") or treffer.get("versionStartExcluding"),
                            "start_inkl": bool(treffer.get("versionStartIncluding")),
                            "ende": treffer.get("versionEndIncluding") or treffer.get("versionEndExcluding"),
                            "ende_inkl": bool(treffer.get("versionEndIncluding")),
                        })

    cache[cve] = daten
    cache["_zuletzt_geholt"] = time.time()
    _cache_speichern(cache)
    return daten


# ------------------------------------------------------------ Version --
def _version_tupel(text):
    """'2.93+42' -> (2, 93, 42); '10.0p2' -> (10, 0, 2); '2025.89' -> (2025, 89)."""
    zahlen = re.findall(r"\d+", text or "")
    return tuple(int(z) for z in zahlen[:4])


def version_im_bereich(version, bereich):
    """Liegt version im Bereich? None, wenn nicht entscheidbar."""
    v = _version_tupel(version)
    if not v:
        return None
    start, ende = bereich.get("start"), bereich.get("ende")

    # Eine gekuerzte Version ist ein Bereich, kein Punkt: "4" steht fuer 4.0 bis
    # 4.x. Liegt der Rand der Luecke mitten darin (z. B. < 4.4.0), ist nichts
    # entschieden - dann None statt einer Behauptung. Vorher galt "4" als
    # kleiner denn 4.4.0, und ein Samba 4.6.12 wurde als bestaetigt gemeldet.
    if len(v) == 1:
        unten = v
        oben = (v[0] + 1,)
        if ende:
            rand = _version_tupel(ende)
            if rand:
                if oben <= rand:
                    return True
                if unten >= rand:
                    return False
                return None
        if start:
            rand = _version_tupel(start)
            if rand:
                if unten >= rand:
                    return True
                if oben <= rand:
                    return False
                return None
        return None

    if start:
        s = _version_tupel(start)
        if s and (v < s if bereich.get("start_inkl") else v <= s):
            return False
    if ende:
        e = _version_tupel(ende)
        if e and (v > e if bereich.get("ende_inkl") else v >= e):
            return False
    return True


def version_aus_dienst(dienst):
    """Die erste vollständige Versionsangabe im Dienstnamen, sonst None."""
    treffer = re.search(r"(\d+\.\d+(?:[a-z]?\d*)?(?:\+\d+)?)", dienst or "")
    return treffer.group(1) if treffer else None


def version_scharf(dienst):
    """Trägt der Fingerabdruck eine exakte Version (x.y) oder nur eine Familie?"""
    # "Samba smbd 4"        -> Familie
    # "OpenSSH 10.0p2"      -> exakt
    # "Dropbear sshd 2025.89" -> exakt
    return version_aus_dienst(dienst) is not None


# ------------------------------------------------------------ Katalog --
def produkt_aus_dienst(dienst, katalog):
    """Welches Produkt steckt in dieser nmap-Dienstzeile?"""
    klein = (dienst or "").lower()
    for name, eintrag in katalog.get("products", {}).items():
        for muster in eintrag.get("match", []):
            if muster.lower() in klein:
                return name
    return None


def empfehlung(produkt, katalog):
    eintrag = katalog.get("products", {}).get(produkt)
    if not eintrag:
        return None
    return {"action": eintrag.get("action"), "source": eintrag.get("source", "")}


# ------------------------------------------------------------- Stufen --
def _aus_cache(cve, produkt, katalog, cache):
    """Bereiche aus dem Zwischenspeicher lesen, ohne Netz."""
    cpe = (katalog.get("products", {}).get(produkt or "") or {}).get("cpe")
    if cpe:
        eintrag = cache.get(f"produkt::{cpe}") or {}
        bereiche = (eintrag.get("cves") or {}).get(cve)
        if bereiche:
            return bereiche
    eintrag = cache.get(cve) or {}
    return eintrag.get("produkte") or []


def stufe(cve, produkt, dienst, katalog, cache=None, netz=True, version=None):
    """(Stufe, Begründung) für einen Befund.

    Reihenfolge ist Absicht: was gar nicht auftreten kann, fliegt zuerst raus.
    Danach entscheidet die NVD, ob die erkannte Version betroffen ist.
    """
    fremd = katalog.get("fremdprodukt", {})
    if cve in fremd.get("windows_only", []) and produkt not in ("fritzbox",):
        return ("verworfen", "Windows-Lücke auf einem Nicht-Windows-Dienst")

    # Die Version aus der CPE-Zeile schlaegt den Dienstnamen: "Werkzeug httpd
    # 3.1.8 (Python 3.13.5)" heisst fuer CPython 3.13.5, nicht 3.1.8.
    if version is None:
        version = version_aus_dienst(dienst)
    if cache is not None:
        # Zuerst aus dem Zwischenspeicher - der gilt eine Woche und kostet kein
        # Netz. Erst wenn dort nichts steht UND Netz erlaubt ist, wird gefragt.
        bereiche = _aus_cache(cve, produkt, katalog, cache)
        if not bereiche and netz:
            cpe = (katalog.get("products", {}).get(produkt or "") or {}).get("cpe")
            if cpe:
                bereiche = hole_produkt(cpe, cache).get(cve) or []
            if not bereiche:
                bereiche = hole_nvd(cve, cache).get("produkte") or []
        if bereiche:
            if version:
                # Nur Bereiche, deren Produkt zum erkannten Dienst passt.
                # Bereiche aus dem Produkt-Index tragen kein 'produkt' - dort
                # ist das Produkt schon durch die Abfrage festgelegt.
                passend = [b for b in bereiche
                           if produkt and (b.get("produkt") or "").lower() in (produkt or "").lower()]
                for bereich in (passend or bereiche):
                    ergebnis = version_im_bereich(version, bereich)
                    if ergebnis is True:
                        return ("bestätigt",
                                f"Version {version} liegt im betroffenen Bereich"
                                + (f" (< {bereich['ende']})" if bereich.get("ende") else ""))
                    if ergebnis is False:
                        return ("verworfen",
                                f"Version {version} liegt außerhalb des betroffenen Bereichs")

    tor = katalog.get("gates", {}).get(cve)
    if tor:
        return ("bedingt", f"Voraussetzung: {tor['needs']}")

    if not version:
        return ("ungeprüft", "Fingerabdruck nennt keine exakte Version")
    if version is not None and len(_version_tupel(version) or ()) == 1:
        return ("ungeprüft", f"Version {version} ist gekürzt - Bereich nicht entscheidbar")
    return ("ungeprüft", "betroffener Bereich nicht ermittelbar")


CPE_ZEILE = re.compile(r"cpe:/[aoh]:([^:\s]+):([^:\s]+)(?::([^:\s]+))?")


def produkt_aus_cpe(kennung, katalog):
    """Produkt und Version aus einer CPE-Kennung der Scanausgabe bestimmen.

    Der Dienstname luegt bei eingebetteten Bibliotheken: "Werkzeug httpd 3.1.8
    (Python 3.13.5)" liefert CVEs, die zu CPython gehoeren. Die CPE-Zeile der
    Ausgabe nennt den wahren Hersteller und das wahre Produkt.
    """
    treffer = CPE_ZEILE.search(kennung)
    if not treffer:
        return (None, None)
    ziel = f"{treffer.group(1)}:{treffer.group(2)}".lower()
    version = treffer.group(3)
    if version in ("*", "-", ""):
        version = None
    for schluessel, eintrag in (katalog.get("products") or {}).items():
        teile = (eintrag.get("cpe") or "").lower().split(":")
        if len(teile) >= 5 and f"{teile[3]}:{teile[4]}" == ziel:
            return (schluessel, version)
    return (None, None)


def beurteile(datei, katalog, cache=None, netz=True):
    """Eine vuln_scan.txt in Befunde mit Stufe und Handlung übersetzen.

    Die CVEs gehören zum PORT, unter dem nmap sie meldet, nicht zum ersten Dienst
    der Datei: vorher bekam ein Samba-Host die Empfehlung für seinen Apache auf
    Port 80 und das Pi-hole die für Dropbear statt für dnsmasq.
    """
    with open(datei, encoding="utf-8", errors="replace") as fh:
        zeilen = fh.read().splitlines()

    aktueller_dienst = ""
    aktueller_port = None
    aktuelles_produkt = None
    aktuelle_version = None
    roh = {}

    for zeile in zeilen:
        diensttreffer = re.match(r"^(\d+)/tcp\s+open\s+\S+\s*(.*)$", zeile)
        if diensttreffer:
            aktueller_port = int(diensttreffer.group(1))
            aktueller_dienst = diensttreffer.group(2).strip()
            aktuelles_produkt = produkt_aus_dienst(aktueller_dienst, katalog)
            aktuelle_version = None
            continue
        if "cpe:/" in zeile:
            # Die CPE-Zeile gilt fuer die folgenden CVEs, bis die naechste kommt.
            aus_cpe, cpe_version = produkt_aus_cpe(zeile, katalog)
            if aus_cpe:
                aktuelles_produkt = aus_cpe
                aktuelle_version = cpe_version
            continue
        if "CVE-" not in zeile:
            continue
        treffer = re.search(r"CVE-\d{4}-\d{3,}", zeile)
        if not treffer:
            continue
        wertung = re.search(r"\t(\d+(?:\.\d+)?)\t", zeile)
        cve = treffer.group(0)
        schluessel = (cve, aktuelles_produkt)
        score = float(wertung.group(1)) if wertung else 0.0
        if schluessel not in roh or score > roh[schluessel][0]:
            roh[schluessel] = (score, aktueller_dienst, aktuelle_version, aktueller_port)

    # Erst filtern, dann urteilen: eine NVD-Anfrage kostet 6,5 s (Ratenbegrenzung),
    # und gezeigt werden ohnehin nur die schwersten je Produkt.
    kandidaten = sorted(roh.items(), key=lambda paar: -paar[1][0])[:ANZAHL_JE_PRODUKT * 4]
    gesehen = {}
    for (cve, produkt), (score, dienst, version, port) in kandidaten:
        grad, grund = stufe(cve, produkt, dienst, katalog, cache, netz, version)
        if grad == "verworfen":
            continue
        befund = Befund(cve=cve, score=score or None, produkt=produkt,
                        dienst=dienst, stufe=grad, grund=grund, version=version,
                        port=port)
        gesehen[(cve, produkt)] = befund

    return sorted(gesehen.values(), key=lambda b: -b.wert())[:ANZAHL_JE_PRODUKT]


def haupt():
    dateien = [a for a in sys.argv[1:] if not a.startswith("--")]
    netz = "--offline" not in sys.argv
    if not dateien:
        print(__doc__)
        return 2

    katalog = lade_katalog()
    cache = _cache_laden()
    for datei in dateien:
        befunde = beurteile(datei, katalog, cache, netz)
        print(f"\n=== {os.path.basename(datei)}")
        if not befunde:
            print("keine Befunde")
            continue
        nach_produkt = {}
        for b in befunde:
            nach_produkt.setdefault(b.produkt, []).append(b)
        for produkt, liste in nach_produkt.items():
            print(f"\n  Produkt: {produkt or 'unbekannt'}  ({liste[0].dienst})")
            for b in liste[:6]:
                print(f"    {b.stufe:11} {b.cve:20} {b.score}  {b.grund}")
            rat = empfehlung(produkt, katalog)
            if rat:
                print(f"    Handlung: {rat['action']}")
    return 0


if __name__ == "__main__":
    sys.exit(haupt())
