"""findings.py - Befunde für die Web-Oberfläche, eingeordnet und mit Handlung.

Die Oberfläche soll nicht nur eine CVE-Liste zeigen, sondern sagen, was gilt:
bestätigt, bedingt, ungeprüft - und was zu tun ist. Dieselbe Einordnung wie das
Kommandozeilen-Werkzeug advisor.py, aber für alle Hosts auf einmal.

Die Auswertung läuft ohne Netz (advisor mit netz=False): Ein Seitenaufruf darf
nicht auf die NVD warten. Das Ergebnis wird 10 Minuten gehalten und zusätzlich in
data/state/findings.json abgelegt, damit ein Neustart nicht leer startet.
"""

import glob
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field

import advisor

HIER = os.path.dirname(os.path.abspath(__file__))
BEFUNDE = os.path.join(HIER, "data", "output", "vulnerabilities")
ZWISCHENSPEICHER = os.path.join(HIER, "data", "state", "findings.json")
HALTBARKEIT = 10 * 60

_IP_AUS_NAME = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})_vuln_scan\.txt$")

@dataclass
class Zustand:
    """Was zuletzt gerechnet wurde."""
    daten: dict | None = None
    zeit: float = 0.0
    laeuft: bool = False


_gesperrt = threading.Lock()
_stand = Zustand()


def _ip_aus_datei(pfad):
    treffer = _IP_AUS_NAME.search(os.path.basename(pfad))
    return treffer.group(1) if treffer else "?"


@dataclass
class CveZeile:
    """Ein CVE innerhalb einer Produktgruppe."""
    cve: str
    score: float | None
    stufe: str
    grund: str
    version: str | None = None
    port: int | None = None


@dataclass
class Gruppe:
    """Ein Produkt auf einem Host, mit allen zugehoerigen CVEs."""
    ip: str
    produkt: str
    dienst: str
    handlung: str | None
    quelle: str
    cves: list[CveZeile] = field(default_factory=list)

    @property
    def schwerste(self) -> float:
        return max((c.score or 0.0) for c in self.cves) if self.cves else 0.0

    def als_dict(self):
        return {
            "ip": self.ip,
            "produkt": self.produkt,
            "dienst": self.dienst,
            "handlung": self.handlung,
            "quelle": self.quelle,
            "schwerste": self.schwerste,
            "cves": [{"cve": c.cve, "score": c.score, "stufe": c.stufe,
                      "grund": c.grund, "version": c.version,
                      "port": c.port} for c in sorted(
                          self.cves, key=lambda c: -(c.score or 0.0))],
        }


def sammeln(verzeichnis=None, katalog=None, netz=False, cache=None):
    """Alle Befunde einordnen, nach Host und Produkt gruppiert."""
    verzeichnis = verzeichnis or BEFUNDE
    katalog = katalog if katalog is not None else advisor.lade_katalog()
    if cache is None:
        # Auch ohne Netz: der einmal geholte Index gilt eine Woche weiter.
        cache = advisor._cache_laden()

    gruppen: dict[tuple[str, str], Gruppe] = {}
    for datei in sorted(glob.glob(os.path.join(verzeichnis, "*_vuln_scan.txt"))):
        ip = _ip_aus_datei(datei)
        try:
            befunde = advisor.beurteile(datei, katalog, cache=cache, netz=netz)
        except Exception:
            continue
        for befund in befunde:
            schluessel = (ip, befund.produkt or "?")
            gruppe = gruppen.get(schluessel)
            if gruppe is None:
                rat = advisor.empfehlung(befund.produkt, katalog) or {}
                gruppe = Gruppe(ip=ip, produkt=befund.produkt or "?", dienst=befund.dienst,
                                handlung=rat.get("action"), quelle=rat.get("source", ""))
                gruppen[schluessel] = gruppe
            gruppe.cves.append(CveZeile(cve=befund.cve, score=befund.score,
                                        stufe=befund.stufe, grund=befund.grund,
                                        version=befund.version,
                                        port=getattr(befund, "port", None)))

    geordnet = sorted(gruppen.values(), key=lambda g: (-g.schwerste, g.ip))
    # Die Stufen tragen Umlaute; die Zaehlung fuehrt ASCII-Schluessel fuer das
    # JSON. Ohne diese Zuordnung stand "0 bestaetigt" neben lauter bestaetigten
    # Zeilen - die Zahlen logen.
    zuordnung = {"bestätigt": "bestaetigt", "bedingt": "bedingt", "ungeprüft": "ungeprueft"}
    zaehlung = {"bestaetigt": 0, "bedingt": 0, "ungeprueft": 0}
    for gruppe in geordnet:
        for cve in gruppe.cves:
            name = zuordnung.get(cve.stufe)
            if name:
                zaehlung[name] += 1

    return {
        "stand": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "hosts": sorted({g.ip for g in geordnet}),
        "gruppen": [g.als_dict() for g in geordnet],
        "zaehlung": zaehlung,
        # Prüfungen ohne CVE (SMB-Signierung, Web-Oberflächen). Sie stehen
        # getrennt von den CVE-Gruppen, weil sie eine andere Art Aussage sind:
        # eine Eigenschaft des Dienstes, kein Eintrag in einer Datenbank.
        "checker": _pruefer_stand(),
        # Ollama discovery (ollama.py) keeps its own JSON; the open servers
        # listed there are findings like any other and stand next to the checks.
        "ollama": ollama_findings(),
        "hinweis": ("Einordnung ohne Netz: Versionsbereiche stammen aus dem "
                    "zuletzt geholten NVD-Index."),
    }

OLLAMA_STATE = os.path.join(HIER, "data", "state", "ollama.json")

def ollama_findings(pfad=None):
    """An open Ollama from the discovery state as rows for the findings page.

    Same shape as a checker finding: ip, target, check, severity, text,
    measured. No network here - only what ollama.py already wrote down.
    """
    pfad = pfad or OLLAMA_STATE
    try:
        with open(pfad, encoding="utf-8") as datei:
            daten = json.load(datei)
    except Exception:
        return []
    rows = []
    for fund in (daten.get("funde") or []):
        if not isinstance(fund, dict):
            continue
        host = str(fund.get("host") or "").strip()
        if not host:
            continue
        port = fund.get("port") or daten.get("port") or 11434
        models = [str(m) for m in (fund.get("modelle") or []) if m]
        usable = [str(m) for m in (fund.get("brauchbar") or []) if m]
        tests = fund.get("tests") or []
        chosen = fund.get("auswahl")
        text = "Ollama answers without login"
        if models:
            names = ", ".join(models[:6]) + (" ..." if len(models) > 6 else "")
            text += f" and offers {len(models)} model(s): {names}"
        if usable:
            text += f". Usable for nrojb: {len(usable)} ({', '.join(usable[:4])})"
        if tests:
            gemessen = ", ".join(f"{t.get('modell')} {t.get('sekunden')} s"
                                 for t in tests if isinstance(t, dict))
            text += f"; answered in: {gemessen}"
        if chosen:
            text += f". Chosen: {chosen}"
        text += ". Anyone in the network can run models on it."
        rows.append({"ip": host, "target": f"{host}:{port}", "check": "ollama",
                     "severity": "notice", "text": text,
                     "measured": {"models": models, "usable": usable,
                                  "chosen": chosen, "tests": tests}})
    return rows

def _pruefer_stand():
    """Letzter Lauf von checker.py, so wie er auf der Platte liegt."""
    try:
        import checker
        return checker.lesen()
    except Exception:
        return None


def _im_hintergrund(verzeichnis, katalog, netz=False):
    try:
        daten = sammeln(verzeichnis, katalog, netz=netz)
    except Exception:
        daten = None
    if daten:
        _schreiben(daten)
    with _gesperrt:
        _stand.daten = daten
        _stand.zeit = time.time()
        _stand.laeuft = False


def _schreiben(daten):
    try:
        os.makedirs(os.path.dirname(ZWISCHENSPEICHER), exist_ok=True)
        seite = ZWISCHENSPEICHER + ".neu"
        with open(seite, "w", encoding="utf-8") as datei:
            json.dump(daten, datei, ensure_ascii=False)
        os.replace(seite, ZWISCHENSPEICHER)
    except Exception:
        pass


def abgleichen(verzeichnis=None):
    """Die fehlenden Versionsbereiche von der NVD holen (im Hintergrund).

    Der Seitenaufbau selbst rechnet immer ohne Netz; dieser Anstoss ist die
    einzige Stelle, die die NVD fragt - ein Aufruf je Produkt, eine Woche
    haltbar. Die Oberflaeche bietet ihn als Knopf an, damit kein heimlicher
    Netzverkehr entsteht.
    """
    with _gesperrt:
        if _stand.laeuft:
            return False
        _stand.laeuft = True
        _stand.zeit = 0.0
    verzeichnis = verzeichnis or BEFUNDE
    threading.Thread(target=_mit_netz, args=(verzeichnis,), daemon=True).start()
    return True


def nach_scan():
    """Nach einem Schwachstellen-Lauf die fehlenden Bereiche nachladen.

    Der Anlass ist der Scan, nicht der Seitenaufruf: was gerade gefunden wurde,
    soll gleich eingeordnet sein. Laeuft im Hintergrund, der Produkt-Index gilt
    eine Woche - ein zweiter Lauf fragt in der Regel gar nichts.
    """
    gestartet = abgleichen()
    if gestartet:
        print("findings: NVD-Abgleich nach dem Scan gestartet", flush=True)
    return gestartet


def _mit_netz(verzeichnis):
    katalog = None
    try:
        katalog = advisor.lade_katalog()
        cache = advisor._cache_laden()
        daten = sammeln(verzeichnis, katalog, netz=True, cache=cache)
    except Exception:
        daten = None
    if daten:
        _schreiben(daten)
    with _gesperrt:
        if daten:
            _stand.daten = daten
            _stand.zeit = time.time()
        _stand.laeuft = False


def _lesen():
    try:
        with open(ZWISCHENSPEICHER, encoding="utf-8") as datei:
            return json.load(datei)
    except Exception:
        return None


def hole(verzeichnis=None, katalog=None):
    """Aktuelle Befunde. Blockiert nie; rechnet im Hintergrund neu."""
    verzeichnis = verzeichnis or BEFUNDE

    with _gesperrt:
        frisch = _stand.daten is not None and time.time() - _stand.zeit < HALTBARKEIT
        if frisch:
            return _stand.daten
        if not _stand.laeuft:
            _stand.laeuft = True
            if katalog is None:
                try:
                    katalog = advisor.lade_katalog()
                except Exception:
                    katalog = None
            if katalog is not None:
                threading.Thread(target=_im_hintergrund,
                                 args=(verzeichnis, katalog), daemon=True).start()
            else:
                _stand.laeuft = False
        vorhanden = _stand.daten

    # Beim ersten Aufruf nach einem Neustart: letzte Rechnung von der Platte.
    return vorhanden if vorhanden is not None else (_lesen() or {
        "stand": None, "hosts": [], "gruppen": [], "zaehlung": {},
        "checker": None, "ollama": [],
        "hinweis": "Erste Auswertung läuft.",
    })


if __name__ == "__main__":
    hole()
    time.sleep(4)
    print(json.dumps(hole(), ensure_ascii=False, indent=1)[:2000])
