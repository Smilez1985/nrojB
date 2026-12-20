"""ollama.py - Ein Ollama im Netz finden, lesen, und ein passendes Modell wählen.

Drei Schritte, jeder einzeln prüfbar:

  1. **finden**   - je Host `GET {basis}/api/tags` mit kurzem Zeitlimit.
  2. **lesen**    - was der Server anbietet: Name, Größe, Familie.
  3. **wählen**   - erst aussortieren (nicht lokal, zu groß, unbekannt), dann aus
                    dem Rest das mit dem höchsten Rang aus `ollama-modelle.json`.

Der Katalog ist die Bremse: Ohne ihn würde irgendein Modell genommen, dessen Namen
niemand beurteilen kann. Was nicht im Katalog steht, wird nicht gewählt - außer man
erlaubt es ausdrücklich.

**Was das nicht ist:** eine Erlaubnis, fremde Rechner zu benutzen. Ein offenes
Ollama im Netz ist zuerst ein *Befund* (es gehört dem Besitzer, und der merkt
nichts davon, dass hier gerechnet wird). Deshalb: gefunden wird immer gemeldet,
benutzt wird nur, was ausdrücklich erlaubt ist (`ai_ollama_auto`), und jeder
Aufruf wird protokolliert. Nur ein Satz, kein Training, keine Datenweitergabe.
"""

import json
import os
import re
import time
import urllib.error
import urllib.request

HIER = os.path.dirname(os.path.abspath(__file__))
KATALOG = os.path.join(HIER, "ollama-modelle.json")

STANDARD_PORT = 11434
MAX_ANTWORT_BYTES = 512 * 1024

_GROESSE = re.compile(r"([\d.]+)\s*([BM])", re.IGNORECASE)


def katalog(pfad=KATALOG):
    try:
        with open(pfad, encoding="utf-8") as datei:
            return json.load(datei)
    except Exception:
        return {"modelle": [], "ausschluss_muster": []}


def _http_lesen(url, timeout=4):
    """GET ohne Anmeldung. Rückgabe: (daten, fehler)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as antwort:
            roh = antwort.read(MAX_ANTWORT_BYTES)
        return json.loads(roh.decode("utf-8", "replace")), ""
    except urllib.error.HTTPError as fehler:
        return None, f"HTTP {fehler.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as fehler:
        return None, str(fehler)[:80]
    except ValueError as fehler:
        return None, f"keine JSON-Antwort: {fehler}"


def modelle_holen(host, port=STANDARD_PORT, timeout=4):
    """Was der Server anbietet. Rückgabe: (liste, fehler)."""
    daten, fehler = _http_lesen(f"http://{host}:{port}/api/tags", timeout)
    if daten is None:
        return [], fehler
    eintraege = daten.get("models") or []
    modelle = []
    for eintrag in eintraege:
        if not isinstance(eintrag, dict):
            continue
        einzeln = eintrag.get("details") or {}
        modelle.append({
            "name": eintrag.get("name") or eintrag.get("model") or "",
            "groesse": eintrag.get("size"),
            "parameter": einzeln.get("parameter_size") or "",
            "familie": einzeln.get("family") or "",
            "quantisierung": einzeln.get("quantization_level") or "",
            # Ollama kennzeichnet Modelle, die auf einem fremden Dienst laufen.
            "ferngesteuert": bool(eintrag.get("remote_host") or eintrag.get("remote_model")),
        })
    return modelle, ""


def ist_lokal(modell, katalog_daten=None):
    """False für Cloud-/Online-Modelle und für Einträge mit Fernverweis."""
    if modell.get("ferngesteuert"):
        return False
    name = str(modell.get("name") or "").lower()
    if not name:
        return False
    for muster in (katalog_daten or katalog()).get("ausschluss_muster", []):
        if muster.lower() in name:
            return False
    return True


def _groesse_b(modell):
    """Parameterzahl in Milliarden, aus Feld oder Name (7b, 3.8b, 14b)."""
    text = str(modell.get("parameter") or "")
    treffer = _GROESSE.search(text)
    if treffer:
        wert = float(treffer.group(1))
        return wert if treffer.group(2).upper() == "B" else wert / 1000.0
    name = str(modell.get("name") or "").lower()
    treffer = re.search(r"[:\-_](\d+(?:\.\d+)?)b(?:\b|[-:])", name)
    if treffer:
        return float(treffer.group(1))
    # Gemma names its small models by effective size: e2b, e4b.
    treffer = re.search(r"[:\-_]e(\d+(?:\.\d+)?)b(?:\b|[-:])", name)
    return float(treffer.group(1)) if treffer else None


def _katalog_treffer(name, katalog_daten, groesse=None):
    """The catalog entry for a model name.

    Two shapes: size-aware entries (family muster plus groesse_b; the name is
    matched by family and the parameter size), and the older prefix form
    (muster is the whole name prefix).
    """
    name = str(name or "").lower()
    if groesse is None:
        groesse = _groesse_b({"name": name})
    for eintrag in katalog_daten.get("modelle", []):
        muster = str(eintrag.get("muster", "")).lower()
        if "groesse_b" in eintrag:
            familie = name.split(":")[0].split("/")[-1]
            if (familie == muster and groesse is not None
                    and abs(float(eintrag["groesse_b"]) - groesse)
                    <= 0.15 * float(eintrag["groesse_b"]) + 0.35):
                return eintrag
            continue
        if name.startswith(muster):
            return eintrag
    return None


def waehlen(angeboten, katalog_daten=None, hoechstens_b=12.0, unbekannte_erlauben=False):
    """Das passendste lokale Modell.

    Rückgabe: (modell, begründung, geprüft). `geprüft` nennt für JEDES angebotene
    Modell, warum es genommen oder aussortiert wurde - sonst ist die Auswahl
    nicht nachvollziehbar, wenn sie einmal überrascht.
    """
    katalog_daten = katalog_daten or katalog()
    geprueft = []

    for modell in angeboten or []:
        name = modell.get("name") or "?"
        if not ist_lokal(modell, katalog_daten):
            geprueft.append(f"{name}: nicht lokal")
            continue
        groesse = _groesse_b(modell)
        if groesse is None:
            if not unbekannte_erlauben:
                geprueft.append(f"{name}: Größe unbekannt")
                continue
        elif groesse > hoechstens_b:
            geprueft.append(f"{name}: {groesse:g}B über der Grenze {hoechstens_b:g}B")
            continue
        eintrag = _katalog_treffer(name, katalog_daten, groesse)
        if eintrag is None:
            if not unbekannte_erlauben:
                geprueft.append(f"{name}: nicht im Katalog")
                continue
            geprueft.append(f"{name}: unbekannt, ausdrücklich erlaubt")
            eintrag = {"rang": 10, "notiz": "unbekannt"}
        geprueft.append(f"{name}: Rang {eintrag.get('rang')}")

    # Auswahl: höchster Rang, bei Gleichstand das kleinere Modell (schneller).
    kandidaten = []
    for modell in angeboten or []:
        if not ist_lokal(modell, katalog_daten):
            continue
        groesse = _groesse_b(modell)
        if groesse is not None and groesse > hoechstens_b:
            continue
        eintrag = _katalog_treffer(modell.get("name"), katalog_daten, groesse)
        if eintrag is None and not unbekannte_erlauben:
            continue
        rang = (eintrag or {}).get("rang", 10)
        kandidaten.append((rang, -(groesse if groesse is not None else 99), modell, eintrag))

    if not kandidaten:
        return None, "kein passendes Modell (" + "; ".join(geprueft[:4]) + ")", geprueft

    kandidaten.sort(key=lambda k: (k[0], k[1]), reverse=True)
    rang, negative_groesse, modell, eintrag = kandidaten[0]
    begruendung = (f"{modell['name']} gewählt (Rang {rang}"
                   f"{', ' + str(eintrag.get('notiz')) if eintrag and eintrag.get('notiz') else ''})")
    return modell, begruendung, geprueft


def geeignet(angeboten, katalog_daten=None, hoechstens_b=12.0, unbekannte_erlauben=False):
    """Which offered models are usable for nrojb: local, known, small enough.

    Each entry says why it is usable or not, so the list can be shown as is.
    Rank and note come from the catalog - it is the pre-selection of models
    that can write a short German sentence at all.
    """
    katalog_daten = katalog_daten or katalog()
    liste = []
    for modell in angeboten or []:
        name = modell.get("name") or "?"
        groesse = _groesse_b(modell)
        eintrag = _katalog_treffer(name, katalog_daten, groesse)
        if not ist_lokal(modell, katalog_daten):
            grund = "not local (cloud or remote model)"
        elif groesse is None:
            grund = "size unknown"
        elif groesse > hoechstens_b:
            grund = f"{groesse:g}B over the limit of {hoechstens_b:g}B"
        elif eintrag is None and not unbekannte_erlauben:
            grund = "not in the catalog"
        else:
            grund = ""
        liste.append({"name": name, "groesse_b": groesse,
                      "rang": (eintrag or {}).get("rang"),
                      "notiz": (eintrag or {}).get("notiz", ""),
                      "brauchbar": grund == "", "grund": grund})
    return liste

PROBE_PROMPT = ("Erkläre in genau einem kurzen deutschen Satz: "
                "Was ist ein offener Netzwerkport?")

def _http_post(url, daten, timeout=25):
    """POST JSON without a third-party package. Returns (dict|None, error)."""
    import urllib.error
    import urllib.request
    koerper = json.dumps(daten).encode("utf-8")
    anfrage = urllib.request.Request(url, data=koerper, method="POST",
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(anfrage, timeout=timeout) as antwort:
            roh = antwort.read(MAX_ANTWORT_BYTES)
        return json.loads(roh.decode("utf-8", "replace")), ""
    except urllib.error.HTTPError as fehler:
        return None, f"HTTP {fehler.code}"
    except (urllib.error.URLError, OSError, TimeoutError) as fehler:
        return None, str(fehler)[:80]
    except ValueError as fehler:
        return None, f"no JSON answer: {fehler}"

def kurztest(host, port, modelle, timeout=60, prompt=PROBE_PROMPT):
    """Let each candidate answer one short German question and time it.

    A model that cannot write one usable German sentence is no help, however
    high its rank - and the answer time is what the user feels. Only the
    candidates that already passed the catalog filter are asked.
    """
    ergebnisse = []
    for name in modelle:
        beginn = time.time()
        anfrage = {"model": name, "prompt": prompt, "stream": False, "think": False}
        antwort, fehler = _http_post(
            f"http://{host}:{port}/api/generate", anfrage, timeout)
        if fehler.startswith("HTTP 400"):
            # Older Ollama servers do not know "think"; ask again without it.
            antwort, fehler = _http_post(
                f"http://{host}:{port}/api/generate",
                {"model": name, "prompt": prompt, "stream": False}, timeout)
        sekunden = round(time.time() - beginn, 2)
        text = str((antwort or {}).get("response") or "").strip()
        tauglich = bool(text) and len(text.split()) >= 4
        ergebnisse.append({"modell": name, "sekunden": sekunden,
                           "antwort": text[:240], "tauglich": tauglich,
                           "fehler": fehler or ("" if tauglich else "answer too short or empty")})
    return ergebnisse

def test_auswahl(host, port, angeboten, katalog_daten=None, hoechstens_b=12.0,
                 timeout=60, prompt=PROBE_PROMPT):
    """Pick from the usable models by a quick real answer.

    Order: filter through the catalog (geeignet), sort by size, leave out the
    biggest of them, test the smaller and middle ones (at most three). For
    nrojb's one sentence the smallest one that answers properly wins - every
    extra billion parameters costs waiting time in front of the user.

    Returns (chosen_model | None, reason, tested list, candidates list).
    """
    kandidaten = [k for k in geeignet(angeboten, katalog_daten, hoechstens_b) if k["brauchbar"]]
    kandidaten.sort(key=lambda k: (k["groesse_b"] if k["groesse_b"] is not None else 99, k["name"]))
    getestet_liste = kandidaten[:-1] if len(kandidaten) > 1 else kandidaten
    getestet_liste = getestet_liste[:3]
    if not getestet_liste:
        return None, "no usable model to test", [], kandidaten
    tests = kurztest(host, port, [k["name"] for k in getestet_liste], timeout, prompt)
    nach_name = {k["name"]: k for k in getestet_liste}
    tauglich = [t for t in tests if t["tauglich"]]
    if not tauglich:
        return None, "none of the tested models answered properly", tests, kandidaten
    bester = min(tauglich, key=lambda t: t["sekunden"])
    eintrag = nach_name.get(bester["modell"], {})
    modell = {"name": bester["modell"]}
    begruendung = (f"{bester['modell']} gewählt (Rang {eintrag.get('rang')}, "
                   f"Antwort in {bester['sekunden']} s)")
    return modell, begruendung, tests, kandidaten

def netz_aus(netkb_datei):
    """Das /24 aus der NetKB ableiten - oder die gesehenen Hosts, wenn es nicht geht."""
    hosts = host_liste(netkb_datei, 999)
    if not hosts:
        return []
    try:
        erstes = hosts[0].split(".")
        return [f"{'.'.join(erstes[:3])}.{i}" for i in range(1, 255)]
    except Exception:
        return hosts


def offene_ports(ips, port=STANDARD_PORT, timeout=0.8, arbeitnehmer=64):
    """Kurzer TCP-Test je Adresse. Rückgabe: Adressen, die antworten.

    Der Test ist Absicht: ein GET auf /api/tags mit langem Zeitlimit je Adresse
    würde bei 254 Adressen Minuten dauern. Ein Verbindungsversuch mit 0,8 s
    beantwortet dieselbe Frage in Sekunden.
    """
    import socket
    from concurrent.futures import ThreadPoolExecutor

    def probe(adresse):
        verbindung = socket.socket()
        verbindung.settimeout(timeout)
        try:
            verbindung.connect((adresse, port))
            return adresse
        except Exception:
            return None
        finally:
            verbindung.close()

    with ThreadPoolExecutor(max_workers=arbeitnehmer) as pool:
        return [a for a in pool.map(probe, ips) if a]


def finden(hosts, port=STANDARD_PORT, timeout=2, hoechstens=8, hoechstens_b=32.0,
           testen=False, test_timeout=60):
    """Ollama-Server unter den Hosts suchen. Rückgabe: Liste brauchbarer Funde.

    First read-only: a GET on /api/tags per host, no banner grab, no change.
    With testen=True the usable candidates (catalog-filtered, smaller and
    middle ones) get one short German question and their answer time is
    measured - that is a model call and only happens when asked for.
    """
    treffer = []
    # Alle pruefen, erst die Antwortenden ausfragen. Der Deckel gilt fuer die
    # Funde, nicht fuer den Pruefbereich - vorher wurden nur die ersten acht
    # Adressen getestet und .100 fiel still heraus.
    antwortende = offene_ports(hosts, port)
    for host in antwortende[:hoechstens]:
        modelle, fehler = modelle_holen(host, port, timeout)
        if fehler or not modelle:
            continue
        fund = {"host": host, "port": port,
                "modelle": [m["name"] for m in modelle]}
        if testen:
            gewaehlt, begruendung, tests, kandidaten = test_auswahl(
                host, port, modelle, hoechstens_b=hoechstens_b, timeout=test_timeout)
            fund["auswahl"] = gewaehlt["name"] if gewaehlt else None
            fund["begruendung"] = begruendung
            fund["brauchbar"] = [k["name"] for k in kandidaten]
            fund["tests"] = tests
        else:
            gewaehlt, begruendung, _geprueft = waehlen(modelle, hoechstens_b=hoechstens_b)
            fund["auswahl"] = gewaehlt["name"] if gewaehlt else None
            fund["begruendung"] = begruendung
            fund["brauchbar"] = [k["name"] for k in geeignet(modelle, hoechstens_b=hoechstens_b)
                                 if k["brauchbar"]]
        treffer.append(fund)
    return treffer


def host_liste(netkb_datei, hoechstens=32):
    """Lebende Hosts aus der NetKB lesen - nur Adressen, nichts weiter."""
    hosts, kopf = [], None
    try:
        import csv
        with open(netkb_datei, encoding="utf-8", errors="replace") as datei:
            leser = csv.DictReader(datei)
            kopf = leser.fieldnames or []
            for zeile in leser:
                if "Alive" in kopf and zeile.get("Alive") != "1":
                    continue
                adresse = (zeile.get("IPs") or "").strip()
                if adresse:
                    hosts.append(adresse)
                if len(hosts) >= hoechstens:
                    break
    except Exception:
        return []
    return hosts


def aktualisieren(zustaende, konfiguration=None, hoechstens_b=None, timeout=2,
                  testen=None, test_timeout=None):
    """Suchen, wählen, Ergebnis ablegen. Rückgabe: der abgelegte Stand.

    Die Größengrenze kommt aus der Konfiguration (`ai_ollama_hoechstens_b`): Sie
    begrenzt die Antwortzeit, nicht unsere Rechenlast - das Modell läuft auf dem
    fremden Server.
    """
    konfiguration = konfiguration or {}
    port = int(konfiguration.get("ai_ollama_port", STANDARD_PORT) or STANDARD_PORT)
    if hoechstens_b is None:
        try:
            hoechstens_b = float(konfiguration.get("ai_ollama_hoechstens_b", 32) or 32)
        except (TypeError, ValueError):
            hoechstens_b = 32.0
    if testen is None:
        testen = bool(konfiguration.get("ai_ollama_testen", True))
    if test_timeout is None:
        try:
            test_timeout = float(konfiguration.get("ai_ollama_test_timeout_s", 60) or 60)
        except (TypeError, ValueError):
            test_timeout = 60.0
    funde = finden(zustaende, port, timeout, hoechstens_b=hoechstens_b,
                   testen=testen, test_timeout=test_timeout)

    brauchbar = [f for f in funde if f.get("auswahl")]
    daten = {
        "zeit": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
        "port": port,
        "funde": funde,
        "basis": f"http://{brauchbar[0]['host']}:{port}/v1" if brauchbar else "",
        "modell": brauchbar[0]["auswahl"] if brauchbar else "",
        "host": brauchbar[0]["host"] if brauchbar else "",
    }
    return daten


def stand_lesen(pfad):
    try:
        with open(pfad, encoding="utf-8") as datei:
            return json.load(datei)
    except Exception:
        return {}


def stand_schreiben(pfad, daten):
    try:
        os.makedirs(os.path.dirname(pfad), exist_ok=True)
        with open(pfad + ".neu", "w", encoding="utf-8") as datei:
            json.dump(daten, datei, ensure_ascii=False, indent=1)
        os.replace(pfad + ".neu", pfad)
        return True
    except Exception:
        return False
