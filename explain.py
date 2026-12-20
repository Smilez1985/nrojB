"""explain.py - Ein Modell darf einen Satz erklären. Entschieden wird nicht dort.

Grundsatz (Design, Abschnitt 9): Die Handlung kommt aus `advice.json`, nie aus
einem Modell. Ein Modell kann erklären, warum diese Handlung zu diesem Befund
passt - es kann keine Stufe ändern, keine Handlung erfinden und nichts nachladen.

Zwei Wege, kein dritter:
  * `openai`     - POST {basis}/chat/completions   (OpenAI, DeepSeek, OpenRouter,
                   LM Studio, jedes Ollama im Netz)
  * `anthropic`  - POST {basis}/messages           (Claude)

Aus, solange niemand es einschaltet. Der Schlüssel steht NIE in der Konfiguration,
sondern in einer Umgebungsvariablen, deren Name dort steht (`ai_key_env`).
Ein fehlender Schlüssel ist kein Fehler, sondern ein Grund, es zu lassen.

Alles Netzwerk geht über `senden`, das im Test ersetzt wird.
"""

import json
import os
import threading
import time
import urllib.error
import urllib.request

MAX_LAENGE = 240

VORGABEN = {
    "ai_enabled": False,
    # Ein gefundenes Ollama im Netz darf sich selbst eintragen. Was das nicht ist:
    # eine Erlaubnis, fremde Rechner zu benutzen - deshalb wird jeder Fund
    # gemeldet und jeder Aufruf protokolliert, und es bleibt bei einem Satz.
    "ai_ollama_auto": True,
    "ai_stil": "openai",          # openai | anthropic
    "ai_basis": "",               # z. B. http://192.0.2.10:11434/v1
    "ai_modell": "",
    "ai_key_env": "NROJB_AI_KEY",
    "ai_timeout_s": 20,
    # Leer = nicht senden. Fuer denkende Modelle auf einem Ollama im Netz:
    # "none" - sonst verbraucht der Denkschritt das knappe max_tokens und der
    # Satz bleibt leer (gemessen 20.12.2026 an qwen3.5 auf .100).
    "ai_reasoning_effort": "",
}

SYSTEM = (
    "Du erklärst einen Befund aus einem Schwachstellen-Scan. "
    "Der Befund und die Handlung stehen fest und sind nicht deine Entscheidung. "
    "Antworte mit GENAU EINEM deutschen Satz, höchstens 200 Zeichen, ohne "
    "Aufzählung, ohne Vorrede, ohne neue Fakten, ohne weitere Schritte. "
    "Erkläre nur, warum die genannte Handlung zu diesem Befund passt. "
    "Wenn du etwas nicht weißt, sag es in diesem einen Satz."
)


def konfig(konfiguration):
    """Die AI-Einstellungen aus der Gesamtkonfiguration ziehen, mit Vorgaben."""
    werte = dict(VORGABEN)
    for schluessel in VORGABEN:
        if schluessel in (konfiguration or {}):
            werte[schluessel] = konfiguration[schluessel]
    return werte


STAND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "state", "ollama.json")

# Höchstens N Aufrufe je Stunde - ein Modell im Netz soll nicht als Last wirken.
STUNDE_MAX = 20
_aufrufe: list[float] = []
_aufruf_sperre = threading.Lock()


def ollama_stand(pfad=None):
    """Der zuletzt gefundene Ollama, falls keine Basis eingetragen ist.

    Der Pfad wird beim Aufruf gelesen, nicht beim Definieren - sonst zeigt ein
    Test ins Leere, weil der Standardwert schon gebunden ist.
    """
    pfad = pfad or STAND
    import json as _json
    try:
        with open(pfad, encoding="utf-8") as datei:
            return _json.load(datei) or {}
    except Exception:
        return {}


def _drossel(jetzt=None):
    """True, wenn in dieser Stunde noch Platz ist."""
    jetzt = time.time() if jetzt is None else jetzt
    with _aufruf_sperre:
        _aufrufe[:] = [t for t in _aufrufe if jetzt - t < 3600]
        if len(_aufrufe) >= STUNDE_MAX:
            return False
        _aufrufe.append(jetzt)
        return True


def bereit(konfiguration, umgebung=None):
    """(True, "") wenn ein Aufruf möglich ist, sonst (False, Grund)."""
    umgebung = os.environ if umgebung is None else umgebung
    werte = konfig(konfiguration)

    # Kein Eintrag von Hand, aber ein gefundenes Ollama: dessen Stand nehmen.
    if not werte["ai_basis"] and werte.get("ai_ollama_auto"):
        stand = ollama_stand()
        if stand.get("basis") and stand.get("modell"):
            werte["ai_basis"] = stand["basis"]
            werte["ai_modell"] = stand["modell"]
            if werte["ai_key_env"] not in umgebung:
                umgebung = dict(umgebung)
                umgebung[werte["ai_key_env"]] = "ollama"   # Ollama prüft keinen Schlüssel

    if not werte["ai_enabled"]:
        return False, "aus (ai_enabled ist falsch)"
    if werte["ai_stil"] not in ("openai", "anthropic"):
        return False, f"unbekannter Stil: {werte['ai_stil']}"
    if not str(werte["ai_basis"]).startswith(("http://", "https://")):
        return False, "keine Basis-Adresse gesetzt"
    if not werte["ai_modell"]:
        return False, "kein Modell gesetzt"
    if not umgebung.get(werte["ai_key_env"]):
        return False, f"kein Schlüssel in ${werte['ai_key_env']}"
    return True, ""


def _anfrage(werte, befund_text, schluessel):
    """(url, headers, body) für den gewählten Stil."""
    basis = str(werte["ai_basis"]).rstrip("/")
    if werte["ai_stil"] == "anthropic":
        url = basis + "/messages"
        headers = {
            "content-type": "application/json",
            "x-api-key": schluessel,
            "anthropic-version": "2023-06-01",
        }
        body = {
            "model": werte["ai_modell"],
            "max_tokens": 200,
            "system": SYSTEM,
            "messages": [{"role": "user", "content": befund_text}],
        }
    else:
        url = basis + "/chat/completions"
        headers = {
            "content-type": "application/json",
            "authorization": f"Bearer {schluessel}",
        }
        body = {
            "model": werte["ai_modell"],
            "max_tokens": 200,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": befund_text},
            ],
        }
        if werte.get("ai_reasoning_effort"):
            body["reasoning_effort"] = werte["ai_reasoning_effort"]
    return url, headers, body


def _antwort_text(werte, roh):
    """Den Text aus der Antwort holen - beide Formen, sonst None."""
    try:
        daten = json.loads(roh)
    except (TypeError, ValueError):
        return None
    if werte["ai_stil"] == "anthropic":
        bloecke = daten.get("content") or []
        for block in bloecke:
            if block.get("type") == "text":
                return block.get("text")
        return None
    auswahl = (daten.get("choices") or [{}])[0]
    return (auswahl.get("message") or {}).get("content")


def _saeubern(text):
    """Ein Satz, eine Zeile, nicht zu lang."""
    if not text:
        return None
    zeile = " ".join(str(text).split())
    if len(zeile) > MAX_LAENGE:
        zeile = zeile[: MAX_LAENGE - 1].rstrip() + "…"
    return zeile or None


def _senden_standard(url, headers, body, timeout):
    anfrage = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(anfrage, timeout=timeout) as antwort:
        return antwort.read().decode("utf-8", "replace")


def befund_text(befund):
    """Was dem Modell gezeigt wird - nur der Befund und die feste Handlung."""
    teile = [
        f"Produkt: {befund.get('produkt') or 'unbekannt'}",
        f"Dienst: {befund.get('dienst') or 'unbekannt'}",
        f"CVE: {befund.get('cve') or '-'}",
        f"Stufe: {befund.get('stufe') or '-'}",
        f"Begründung: {befund.get('grund') or '-'}",
        f"Festgelegte Handlung: {befund.get('handlung') or '-'}",
    ]
    return "\n".join(teile)


def erklaere(befund, konfiguration, umgebung=None, senden=None):
    """Einen Satz vom Modell holen. None, wenn es nicht geht - nie eine Ausnahme."""
    umgebung = os.environ if umgebung is None else umgebung
    geht, _grund = bereit(konfiguration, umgebung)
    if not geht:
        return None

    if not _drossel():
        return None

    werte = konfig(konfiguration)
    url, headers, body = _anfrage(werte, befund_text(befund), umgebung[werte["ai_key_env"]])
    senden = senden or _senden_standard
    try:
        roh = senden(url, headers, body, float(werte["ai_timeout_s"]))
    except (urllib.error.URLError, OSError, TimeoutError):
        return None
    except Exception:
        return None
    return _saeubern(_antwort_text(werte, roh))
