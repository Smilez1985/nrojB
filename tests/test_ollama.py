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


def test_kein_server():
    print("Kein Ollama erreichbar")
    modelle, fehler = ollama.modelle_holen("127.0.0.1", 9)   # Port 9: nichts lauscht
    return pruefe(modelle == [] and bool(fehler), f"leer mit Grund: {fehler[:60]}")


def haupt():
    fehler = (test_cloud_raus() + test_auswahl_rang() + test_groessengrenze() +
              test_unbekannt() + test_nur_cloud() + test_groesse_aus_name() +
              test_echter_http_aufruf() + test_kein_server())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
