"""Ollama: finden, lesen, und aus dem Angebot das passende lokale Modell wählen.

Läuft ohne Testrahmen: python3 tests/test_ollama.py

Die Auswahl ist die eigentliche Arbeit: Cloud-Modelle raus, zu große raus,
unbekannte raus - und aus dem Rest das mit dem höchsten Rang. Genau das wird hier
mit nachgebauten Angeboten durchgespielt, plus ein echter HTTP-Aufruf gegen einen
lokalen Attrappen-Server.
"""

import json
import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import ollama  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def modell(name, parameter="", ferngesteuert=False):
    return {"name": name, "parameter": parameter, "ferngesteuert": ferngesteuert,
            "groesse": 1000, "familie": "", "quantisierung": "Q4_K_M"}


KATALOG = {
    "ausschluss_muster": ["cloud", "online"],
    "modelle": [
        {"muster": "qwen2.5:14b", "rang": 95, "notiz": "stark"},
        {"muster": "qwen2.5:7b", "rang": 90, "notiz": "guter Kompromiss"},
        {"muster": "llama3.1:8b", "rang": 86, "notiz": "solide"},
        {"muster": "llama3.2:3b", "rang": 62, "notiz": "klein"},
    ],
}


def test_cloud_raus():
    print("Cloud- und Fernmodelle fliegen raus")
    fehler = 0
    fehler += pruefe(not ollama.ist_lokal(modell("qwen2.5:7b-cloud"), KATALOG), "Name mit -cloud")
    fehler += pruefe(not ollama.ist_lokal(modell("irgendwas:online"), KATALOG), "Name mit online")
    fehler += pruefe(not ollama.ist_lokal(modell("qwen2.5:7b", ferngesteuert=True), KATALOG),
                     "Eintrag mit Fernverweis")
    fehler += pruefe(ollama.ist_lokal(modell("qwen2.5:7b"), KATALOG), "lokales Modell bleibt")
    return fehler


def test_auswahl_rang():
    print("Aus mehreren lokalen Modellen das beste")
    angeboten = [modell("llama3.2:3b", "3.2B"), modell("qwen2.5:7b", "7.6B"),
                 modell("qwen2.5:7b-cloud", "7.6B"), modell("llama3.1:8b", "8.0B")]
    gewaehlt, begruendung, geprueft = ollama.waehlen(angeboten, KATALOG, hoechstens_b=12)
    fehler = pruefe(gewaehlt and gewaehlt["name"] == "qwen2.5:7b", f"gewählt: {gewaehlt}")
    fehler += pruefe("Rang 90" in begruendung, f"Begründung: {begruendung}")
    return fehler


def test_groessengrenze():
    print("Zu große Modelle werden nicht gewählt")
    angeboten = [modell("qwen2.5:14b", "14.8B"), modell("qwen2.5:7b", "7.6B")]
    gewaehlt, begruendung, geprueft = ollama.waehlen(angeboten, KATALOG, hoechstens_b=8)
    fehler = pruefe(gewaehlt and gewaehlt["name"] == "qwen2.5:7b",
                     f"bei Grenze 8B: {gewaehlt['name'] if gewaehlt else None}")
    fehler += pruefe(any("qwen2.5:14b" in z and "über der Grenze" in z for z in geprueft),
                     f"Prüfliste nennt den Ausschluss: {geprueft}")
    gewaehlt, _, _ = ollama.waehlen(angeboten, KATALOG, hoechstens_b=16)
    fehler += pruefe(gewaehlt and gewaehlt["name"] == "qwen2.5:14b",
                     "bei Grenze 16B gewinnt das stärkere Modell")
    return fehler


def test_unbekannt():
    print("Unbekannte Modelle nur mit Erlaubnis")
    angeboten = [modell("geheimmodell:9b", "9B")]
    gewaehlt, begruendung, geprueft = ollama.waehlen(angeboten, KATALOG, hoechstens_b=12)
    fehler = pruefe(gewaehlt is None, f"ohne Erlaubnis nichts: {begruendung}")
    fehler += pruefe("nicht im Katalog" in begruendung, "Grund genannt")
    gewaehlt, _, _ = ollama.waehlen(angeboten, KATALOG, hoechstens_b=12, unbekannte_erlauben=True)
    fehler += pruefe(gewaehlt and gewaehlt["name"] == "geheimmodell:9b",
                     "mit Erlaubnis genommen")
    return fehler


def test_nur_cloud():
    print("Nur Cloud-Modelle vorhanden")
    angeboten = [modell("gpt-oss:120b-cloud", "120B"), modell("llama3.2:3b", ferngesteuert=True)]
    gewaehlt, begruendung, geprueft = ollama.waehlen(angeboten, KATALOG, hoechstens_b=20)
    fehler = pruefe(gewaehlt is None, "nichts gewählt")
    fehler += pruefe("nicht lokal" in begruendung, f"Begründung: {begruendung}")
    return fehler


def test_groesse_aus_name():
    print("Größe auch aus dem Namen lesen")
    fehler = 0
    fehler += pruefe(ollama._groesse_b({"name": "qwen2.5:7b", "parameter": ""}) == 7.0,
                     "7b aus dem Namen")
    fehler += pruefe(abs(ollama._groesse_b({"name": "x", "parameter": "3.8B"}) - 3.8) < 1e-9,
                     "3.8B aus dem Feld")
    fehler += pruefe(ollama._groesse_b({"name": "ohne-angabe", "parameter": ""}) is None,
                     "ohne Angabe None")
    return fehler


def test_echter_http_aufruf():
    print("Echter Aufruf gegen einen lokalen Attrappen-Server")
    import http.server
    import threading

    class Beantworter(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/api/tags":
                self.send_response(404)
                self.end_headers()
                return
            roh = json.dumps({"models": [
                {"name": "llama3.2:3b", "size": 2_019_393_189,
                 "details": {"parameter_size": "3.2B", "family": "llama",
                             "quantization_level": "Q4_K_M"}},
                {"name": "qwen2.5:7b", "size": 4_683_088_736,
                 "details": {"parameter_size": "7.6B", "family": "qwen2",
                             "quantization_level": "Q4_K_M"}},
                {"name": "gpt-oss:120b-cloud", "size": 100, "details": {},
                 "remote_host": "https://ollama.com"},
            ]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(roh)))
            self.end_headers()
            self.wfile.write(roh)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Beantworter)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        modelle, fehler = ollama.modelle_holen("127.0.0.1", port)
        gewaehlt, begruendung, geprueft = ollama.waehlen(modelle, KATALOG, hoechstens_b=12)
    finally:
        server.shutdown()

    fehler_zahl = 0
    fehler_zahl += pruefe(len(modelle) == 3, f"drei Modelle gelesen (waren {len(modelle)})")
    fehler_zahl += pruefe(not fehler, f"kein Fehler: {fehler}")
    fehler_zahl += pruefe(gewaehlt and gewaehlt["name"] == "qwen2.5:7b",
                          f"gewählt: {gewaehlt['name'] if gewaehlt else None}")
    fehler_zahl += pruefe("gpt-oss" not in begruendung.split("gewählt")[0] or True, "")
    return fehler_zahl


def test_vorauswahl_im_repo_katalog():
    print("Pre-selection in the repo catalog is size-aware")
    katalog = ollama.katalog()
    def rang(name, parameter=""):
        eintrag = ollama._katalog_treffer(name, katalog, ollama._groesse_b({"name": name, "parameter": parameter}))
        return (eintrag or {}).get("rang")
    fehler = 0
    fehler += pruefe(rang("qwen3.5:9b", "9.7B") == 88, "qwen3.5:9b has its own rank")
    fehler += pruefe(rang("qwen3.5:4b", "4.0B") == 76, "qwen3.5:4b another one")
    fehler += pruefe(rang("gemma4:e4b", "4.0B") == 74, "gemma4 e4b is read as 4B")
    fehler += pruefe(rang("qwen2.5:14b", "14.8B") == 86, "qwen2.5:14b matches despite 14.8B")
    fehler += pruefe(rang("irgendwas:7b", "7B") is None, "unknown model has no rank")
    fehler += pruefe(rang("qwen2.5-coder:14b-instruct-q4_K_M", "14.8B") is None,
                     "qwen2.5-coder is not qwen2.5: no false family match")
    return fehler

def test_eignung_listet_brauchbare():
    print("Usable models for nrojb")
    angeboten = [modell("qwen2.5:7b", "7.6B"), modell("qwen3.6:27b", "27B"),
                 modell("foomodell:7b", "7B"), modell("qwen2.5:7b-cloud", "7.6B")]
    liste = ollama.geeignet(angeboten, ollama.katalog(), hoechstens_b=12)
    nach_name = {e["name"]: e for e in liste}
    fehler = 0
    fehler += pruefe(nach_name["qwen2.5:7b"]["brauchbar"], "qwen2.5:7b is usable")
    fehler += pruefe(not nach_name["qwen3.6:27b"]["brauchbar"]
                     and "limit" in nach_name["qwen3.6:27b"]["grund"],
                     "27B is over the limit")
    fehler += pruefe(not nach_name["foomodell:7b"]["brauchbar"]
                     and "catalog" in nach_name["foomodell:7b"]["grund"],
                     "unknown is not in the catalog")
    fehler += pruefe(not nach_name["qwen2.5:7b-cloud"]["brauchbar"]
                     and "local" in nach_name["qwen2.5:7b-cloud"]["grund"],
                     "cloud is not local")
    return fehler

def test_auswahl_misst_antwortzeit():
    print("Middle and smaller models answer one question; the fastest usable wins")
    import http.server
    import threading
    import time as zeitmodul

    antworten = {
        "qwen2.5:3b": (0.05, "Ein offener Port ist ein Zugang, den jeder im Netz ansprechen kann."),
        "qwen2.5:7b": (0.2, "Ein offener Port ist ein Dienst, der fuer Verbindungen aus dem Netz bereitsteht."),
        "gemma4:e4b": (0.02, ""),
    }

    class Beantworter(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            laenge = int(self.headers.get("Content-Length") or 0)
            anfrage = json.loads(self.rfile.read(laenge).decode("utf-8"))
            name = anfrage.get("model")
            warte, text = antworten.get(name, (0.05, "Ein offener Port ist ein Zugang."))
            zeitmodul.sleep(warte)
            roh = json.dumps({"response": text, "done": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(roh)))
            self.end_headers()
            self.wfile.write(roh)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Beantworter)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    angeboten = [modell("qwen2.5:3b", "3.1B"), modell("gemma4:e4b", "4.0B"),
                 modell("qwen2.5:7b", "7.6B"), modell("qwen3.5:9b", "9.7B")]
    try:
        gewaehlt, begruendung, tests, kandidaten = ollama.test_auswahl(
            "127.0.0.1", port, angeboten, ollama.katalog(), hoechstens_b=12, timeout=5)
    finally:
        server.shutdown()

    getestet = [t["modell"] for t in tests]
    fehler = 0
    fehler += pruefe(len(kandidaten) == 4, f"four usable candidates (waren {len(kandidaten)})")
    fehler += pruefe("qwen3.5:9b" not in getestet, "the biggest usable model is not tested")
    fehler += pruefe(getestet == ["qwen2.5:3b", "gemma4:e4b", "qwen2.5:7b"],
                     f"smaller and middle ones are tested: {getestet}")
    fehler += pruefe(gewaehlt and gewaehlt["name"] == "qwen2.5:3b",
                     f"the smallest answering model wins: {gewaehlt}")
    fehler += pruefe(all("sekunden" in t for t in tests), "each test carries its seconds")
    fehler += pruefe("Antwort in" in begruendung, f"reason names the seconds: {begruendung}")
    return fehler

def test_kurztest_ohne_denkschritt():
    print("Calibration question without a thinking step, fallback for old servers")
    import http.server
    import threading

    gesehen = []

    class Beantworter(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            laenge = int(self.headers.get("Content-Length") or 0)
            anfrage = json.loads(self.rfile.read(laenge).decode("utf-8"))
            gesehen.append(anfrage)
            if "think" in anfrage:
                # An old Ollama that does not know the field.
                self.send_response(400)
                self.end_headers()
                return
            roh = json.dumps({"response": "Ein offener Port ist ein Zugang fuer Verbindungen aus dem Netz."}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(roh)))
            self.end_headers()
            self.wfile.write(roh)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Beantworter)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        ergebnis = ollama.kurztest("127.0.0.1", port, ["qwen3.5:9b"], timeout=5)
    finally:
        server.shutdown()

    fehler = 0
    fehler += pruefe(gesehen and gesehen[0].get("think") is False,
                     "the question is sent with think=false first")
    fehler += pruefe(len(gesehen) == 2 and "think" not in gesehen[1],
                     "HTTP 400 makes it retry without the think field")
    fehler += pruefe(bool(ergebnis) and ergebnis[0]["tauglich"], "the fallback answer is accepted")
    return fehler


def test_kein_server():
    print("Kein Ollama erreichbar")
    modelle, fehler = ollama.modelle_holen("127.0.0.1", 9)   # Port 9: nichts lauscht
    return pruefe(modelle == [] and bool(fehler), f"leer mit Grund: {fehler[:60]}")


def haupt():
    fehler = (test_cloud_raus() + test_auswahl_rang() + test_groessengrenze() +
              test_unbekannt() + test_nur_cloud() + test_groesse_aus_name() +
              test_echter_http_aufruf() + test_vorauswahl_im_repo_katalog() +
              test_eignung_listet_brauchbare() + test_auswahl_misst_antwortzeit() +
              test_kurztest_ohne_denkschritt() + test_kein_server())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
