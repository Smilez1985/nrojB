"""Reaktionsschicht über die Weboberfläche: lesen, entscheiden, nichts ausführen.

Laeuft ohne Testrahmen:  python3 tests/test_reaktion_web.py

Der Weg ist kurz und soll es bleiben:
    GET  /reaktion                -> Vorschläge als JSON
    POST /reaktion/entscheiden    -> Entscheidung festhalten
Eine Freigabe schreibt nur die Entscheidung fest (Design §10b); es gibt in
diesem Zweig keinen Code, der etwas ausführt.
"""

import json
import os
import sys
import tempfile

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import reaktion  # noqa: E402
import utils  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


class FakeHandler:
    """So viel HTTP-Handler, wie die Routen brauchen."""

    def __init__(self, koerper=b"", kopf=None):
        import io
        self.rfile = io.BytesIO(koerper)
        self.wfile = io.BytesIO()
        self.headers = kopf if kopf is not None else {"Content-Length": str(len(koerper))}
        self.code = None

    def send_response(self, code):
        self.code = code

    def send_header(self, *args):
        pass

    def end_headers(self):
        pass


def dienst(ablage):
    """Ein WebUtils-Objekt ohne echten Dienst - nur was die Routen anfassen."""
    w = utils.WebUtils.__new__(utils.WebUtils)

    class _Log:
        def info(self, *a):
            pass

        def error(self, *a):
            pass

        def warning(self, *a):
            pass

    w.logger = _Log()
    return w


def mit_ablage(ablage, fn):
    alt = reaktion.ABLAGE
    reaktion.ABLAGE = ablage
    try:
        return fn()
    finally:
        reaktion.ABLAGE = alt


def test_entscheiden_schreibt_fest_und_meldet_klar():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        ablage = os.path.join(tmp, "reaktion.json")

        def lauf():
            daten = reaktion.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                         reaktion.aus_pruefer({"befunde": [{
                                             "ip": "192.0.2.10", "ziel": "192.0.2.10:445",
                                             "pruefung": "smb", "schwere": "hoch",
                                             "stand": "2026-12-13T01:00:00",
                                             "text": "SMB kann keine Signierung.",
                                             "gemessen": {"signierung": "keine"}}]}))
            reaktion.speichern(daten, ablage)
            kennung = daten["vorschlaege"][0]["id"]

            koerper = json.dumps({"id": kennung, "entscheidung": "freigegeben",
                                  "grund": "aber vorher sichern"}).encode()
            antwort = FakeHandler(koerper)
            dienst(ablage).entscheide_reaktion(antwort)
            ergebnis = json.loads(antwort.wfile.getvalue().decode())
            fehler_local = 0
            fehler_local += pruefe(antwort.code == 200, f"HTTP 200 (war: {antwort.code})")
            fehler_local += pruefe(ergebnis.get("status") == "success", "Antwort meldet Erfolg")
            fehler_local += pruefe("nichts" in ergebnis.get("hinweis", "").lower(),
                                   f"Antwort sagt, dass nichts ausgefuehrt wurde ({ergebnis.get('hinweis')})")
            gespeichert = reaktion.laden(ablage)
            fehler_local += pruefe(gespeichert["vorschlaege"][0]["zustand"] == "freigegeben",
                                   "Zustand liegt in der Ablage")
            fehler_local += pruefe(gespeichert["entscheidungen"][-1]["begruendung"] == "aber vorher sichern",
                                   "Grund des Menschen ist mitgeschrieben")
            return fehler_local

        fehler += mit_ablage(ablage, lauf)
    return fehler


def test_unbekannte_kennung_und_falscher_zustand():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        ablage = os.path.join(tmp, "reaktion.json")
        reaktion.speichern({"vorschlaege": [], "entscheidungen": []}, ablage)

        antwort = FakeHandler(json.dumps({"id": "gibtsnicht", "entscheidung": "freigegeben"}).encode())
        dienst(ablage).entscheide_reaktion(antwort)
        fehler += pruefe(antwort.code == 404, f"unbekannte Kennung -> 404 (war: {antwort.code})")

        antwort = FakeHandler(json.dumps({"id": "x", "entscheidung": "ausgefuehrt"}).encode())
        dienst(ablage).entscheide_reaktion(antwort)
        fehler += pruefe(antwort.code in (404, 400), f"erfundener Zustand wird abgewiesen (war: {antwort.code})")

        antwort = FakeHandler(b"{kein json")
        dienst(ablage).entscheide_reaktion(antwort)
        fehler += pruefe(antwort.code == 400, f"kaputte Anfrage -> 400 (war: {antwort.code})")

        antwort = FakeHandler(b"{}")
        dienst(ablage).entscheide_reaktion(antwort)
        fehler += pruefe(antwort.code == 400, f"fehlende Felder -> 400 (war: {antwort.code})")
    return fehler


def test_lesen_liefert_die_sechs_felder():
    fehler = 0
    with tempfile.TemporaryDirectory() as tmp:
        ablage = os.path.join(tmp, "reaktion.json")
        daten = reaktion.einarbeiten({"vorschlaege": [], "entscheidungen": []},
                                     reaktion.aus_pruefer({"befunde": [{
                                         "ip": "192.0.2.11", "ziel": "192.0.2.11:445",
                                         "pruefung": "smb", "schwere": "hoch",
                                         "stand": "2026-12-13T01:00:00", "text": "x",
                                         "gemessen": {"signierung": "keine"}}]}))
        reaktion.speichern(daten, ablage)

        antwort = FakeHandler()
        mit_ablage(ablage, lambda: dienst(ablage).serve_reaktion(antwort))
        gelesen = json.loads(antwort.wfile.getvalue().decode())
        fehler += pruefe(antwort.code == 200, "HTTP 200 beim Lesen")
        fehler += pruefe(len(gelesen.get("vorschlaege") or []) == 1, "ein Vorschlag kommt an")
        v = gelesen["vorschlaege"][0]
        for feld in reaktion.PFLICHTFELDER:
            fehler += pruefe(bool(v.get(feld)), f"Feld '{feld}' steht in der Antwort")
    return fehler


def test_verdrahtung():
    """Ohne Route und ohne Lauf im Orchestrator bleibt die Seite leer."""
    fehler = 0
    with open(os.path.join(WURZEL, "webapp.py"), encoding="utf-8") as datei:
        text = datei.read()
    fehler += pruefe("/reaktion/entscheiden" in text, "POST-Route existiert")
    fehler += pruefe("self.path == '/reaktion'" in text, "GET-Route existiert")
    fehler += pruefe("reaktion.html" in text, "Seite wird ausgeliefert")
    with open(os.path.join(WURZEL, "orchestrator.py"), encoding="utf-8") as datei:
        orch = datei.read()
    fehler += pruefe("reaktion.einarbeiten(" in orch, "Orchestrator baut Vorschlaege nach dem Prueferlauf")
    with open(os.path.join(WURZEL, "web", "reaktion.html"), encoding="utf-8") as datei:
        seite = datei.read()
    fehler += pruefe("reaktion.js" in seite, "Seite laedt ihr Skript")
    return fehler


def main():
    print("Vorschlaege im Web: lesen, entscheiden, nicht ausfuehren")
    fehler = 0
    for test in (test_entscheiden_schreibt_fest_und_meldet_klar,
                 test_unbekannte_kennung_und_falscher_zustand,
                 test_lesen_liefert_die_sechs_felder, test_verdrahtung):
        kopf = (test.__doc__ or "").strip().split("\n")[0]
        print(f"\n{test.__name__} - {kopf}")
        fehler += test()
    print(f"\nBilanz: {'alles gruen' if not fehler else f'{fehler} Fehler'}")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
