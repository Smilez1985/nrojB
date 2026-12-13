"""webcheck.py - Web-Oberflächen und TLS ansehen, ohne anzuklopfen.

Was hier passiert, tut jeder Browser bei jedem Besuch: verbinden, aushandeln,
eine Seite holen, Kopfzeilen lesen. Kein Login, kein Formular absenden, kein
Pfad raten, kein Schreiben.

Gemessen wird dreierlei:

  * **TLS** - ausgehandelte Version, Cipher, Zertifikat (Ablauf, selbstsigniert).
  * **HTTP** - Status, `Server`, Sicherheits-Header, ob eine Anmeldemaske
    ausgeliefert wird (nur das Vorhandensein eines Passwortfelds).
  * **Nichts weiter** - was daraus folgt, steht in `bewerte_header()` und ist
    bewusst als Hinweis formuliert, nicht als Schwachstelle.
"""

import http.client
import re
import socket
import ssl
import time

MAX_ANTWORT = 64 * 1024      # nur der Kopf der Seite, mehr braucht es nicht
MAX_TITEL = 80

# Kopfzeilen, deren Fehlen ein Hinweis ist. HSTS nur ueber TLS sinnvoll.
HEADER_PFLICHT = {
    "strict-transport-security": "HSTS fehlt - der erste Aufruf kann abgefangen werden",
    "content-security-policy": "CSP fehlt - eingeschleuster Skriptcode wird nicht begrenzt",
    "x-frame-options": "kein Framing-Schutz - die Oberfläche lässt sich einbetten (Klickjacking)",
    "x-content-type-options": "kein nosniff - der Browser darf den Typ raten",
    "referrer-policy": "keine Referrer-Policy - Adressen können nach außen lecken",
}

_TITEL = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_PASSWORT = re.compile(r"type\s*=\s*[\"']?password", re.IGNORECASE)


def saeubern(text, laenge=MAX_TITEL):
    """Fremdtext zähmen - dieselbe Regel wie im Bericht."""
    if text is None:
        return ""
    roh = "".join(z for z in str(text) if z.isprintable() and z not in "\r\n\t")
    zeile = " ".join(roh.split())
    return zeile[:laenge] if len(zeile) <= laenge else zeile[:laenge - 1] + "…"


def titel(html):
    treffer = _TITEL.search(html or "")
    return saeubern(treffer.group(1)) if treffer else ""


def hat_anmeldung(html):
    """Nur das Vorhandensein eines Passwortfelds - keine Aussage über Sicherheit."""
    return bool(_PASSWORT.search(html or ""))


def bewerte_header(header, mit_tls=True):
    """Aus den Kopfzeilen die Hinweise bilden. Reine Funktion, gut prüfbar."""
    vorhanden = {str(k).lower(): str(v) for k, v in (header or {}).items()}
    fehlend, hinweise = [], []
    for name, text in HEADER_PFLICHT.items():
        if name == "strict-transport-security" and not mit_tls:
            continue
        if name not in vorhanden:
            fehlend.append(name)
            hinweise.append({"feld": name, "text": text, "schwere": "hinweis"})
    return {"fehlend": fehlend, "hinweise": hinweise, "vorhanden": vorhanden}


def zertifikat_aus_der(der, jetzt=None):
    """Zertifikat aus den DER-Bytes lesen.

    Nötig, weil `getpeercert()` bei abgeschalteter Prüfung ein LEERES Wörterbuch
    liefert - nur die Bytes sind da. Ohne diesen Weg stand im Bericht "Ablauf
    None", was wie "keine Angabe" aussah, aber "nicht gelesen" bedeutete.
    """
    if not der:
        return {"lesbar": False, "grund": "kein Zertifikat erhalten"}
    try:
        from cryptography import x509
    except ImportError:
        return {"lesbar": False, "grund": "cryptography fehlt"}
    jetzt = time.time() if jetzt is None else jetzt
    try:
        zert = x509.load_der_x509_certificate(der)
    except Exception as fehler:            # noqa: BLE001
        return {"lesbar": False, "grund": saeubern(fehler, 60)}

    ablauf = getattr(zert, "not_valid_after_utc", None)
    ablauf_s = ablauf.timestamp() if ablauf else None
    tage = int((ablauf_s - jetzt) // 86400) if ablauf_s else None
    try:
        sans = [saeubern(wert, 60) for wert in
                zert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)][:8]
    except Exception:
        sans = []
    aussteller = zert.issuer.rfc4514_string()
    inhaber = zert.subject.rfc4514_string()
    return {
        "lesbar": True,
        "tage_bis_ablauf": tage,
        "abgelaufen": bool(tage is not None and tage < 0),
        "laeuft_bald_ab": bool(tage is not None and 0 <= tage < 30),
        "selbstsigniert": aussteller == inhaber,
        "inhaber": saeubern(inhaber, 80),
        "aussteller": saeubern(aussteller, 80),
        "sans": sans,
    }


def zertifikat_bewerten(cert, jetzt=None):
    """Ablauf und Echtheit aus dem Zertifikat. Ohne zusätzliche Bibliothek."""
    if not cert:
        return None
    jetzt = time.time() if jetzt is None else jetzt
    try:
        ablauf = ssl.cert_time_to_seconds(cert.get("notAfter", ""))
    except (ValueError, TypeError):
        ablauf = None
    tage = int((ablauf - jetzt) // 86400) if ablauf else None
    aussteller = dict(x[0] for x in cert.get("issuer", []) if x)
    inhaber = dict(x[0] for x in cert.get("subject", []) if x)
    return {
        "tage_bis_ablauf": tage,
        "abgelaufen": bool(tage is not None and tage < 0),
        "laeuft_bald_ab": bool(tage is not None and 0 <= tage < 30),
        "selbstsigniert": bool(aussteller and aussteller == inhaber),
        "inhaber": saeubern(inhaber.get("commonName", ""), 60),
        "aussteller": saeubern(aussteller.get("organizationName", ""), 60),
        # SAN kommt als (Typ, Wert) - der Wert ist gemeint, nicht das Tupel.
        "sans": [saeubern(eintrag[1] if isinstance(eintrag, (tuple, list)) and len(eintrag) > 1
                          else eintrag, 60)
                 for eintrag in (cert.get("subjectAltName") or [])][:8],
    }


def _holen(host, port, mit_tls, timeout):
    """Eine Seite holen. Rückgabe: (status, header, html, tls, fehler)."""
    tls_daten = None
    if mit_tls:
        # Wir wollen das Zertifikat SEHEN, nicht ihm glauben: Prüfung aus, lesen an.
        kontext = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        kontext.check_hostname = False
        kontext.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as roh_sock:
            with kontext.wrap_socket(roh_sock, server_hostname=host) as roh:
                tls_daten = {
                    "version": roh.version(),
                    "cipher": (roh.cipher() or ("?",))[0],
                }
                # Bytes statt dict: bei CERT_NONE ist getpeercert() leer.
                gelesen = zertifikat_aus_der(roh.getpeercert(binary_form=True))
                tls_daten.update(gelesen or {})

    if mit_tls:
        klient = http.client.HTTPSConnection(host, port, timeout=timeout, context=kontext)
    else:
        klient = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        klient.request("GET", "/", headers={"User-Agent": "Bjorn-Scanner (nicht-invasiv)"})
        antwort = klient.getresponse()
        roh = antwort.read(MAX_ANTWORT)
        return (antwort.status, dict(antwort.getheaders()),
                roh.decode("utf-8", "replace"), tls_daten, "")
    finally:
        klient.close()


def pruefe(host, port, timeout=4, mit_tls=None):
    """Eine Web-Oberfläche ansehen. Nie eine Ausnahme nach außen."""
    if mit_tls is None:
        mit_tls = port in (443, 8443, 9443)
    ergebnis = {
        "host": saeubern(host, 60), "port": port, "tls_geprueft": bool(mit_tls),
        "erreichbar": False, "fehler": "", "tls": None, "http": None,
    }
    try:
        status, header, html, tls_daten, fehler = _holen(host, port, mit_tls, timeout)
    except (socket.timeout, TimeoutError):
        ergebnis["fehler"] = "Zeitüberschreitung"
        return ergebnis
    except ssl.SSLError as fehler:
        ergebnis["fehler"] = f"TLS: {saeubern(fehler, 80)}"
        return ergebnis
    except (OSError, http.client.HTTPException) as fehler:
        ergebnis["fehler"] = saeubern(fehler, 80)
        return ergebnis
    except Exception as fehler:            # noqa: BLE001 - nie abstürzen
        ergebnis["fehler"] = saeubern(fehler, 80)
        return ergebnis

    ergebnis["erreichbar"] = True
    ergebnis["tls"] = tls_daten
    bewerbung = bewerte_header(header, mit_tls)
    ergebnis["http"] = {
        "status": status,
        "server": saeubern(bewerbung["vorhanden"].get("server", ""), 60),
        "titel": titel(html),
        "anmeldung": hat_anmeldung(html),
        "fehlende_header": bewerbung["fehlend"],
        "hinweise": bewerbung["hinweise"],
    }
    return ergebnis
