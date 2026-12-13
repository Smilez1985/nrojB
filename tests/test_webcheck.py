"""Web-/TLS-Prüfer: was er misst, und was er daraus NICHT schließt.

Läuft ohne Testrahmen: python3 tests/test_webcheck.py

Der Netzwerkteil wird gegen einen lokalen Attrappen-Server geprüft (echter
HTTP-Aufruf), die Bewertung gegen feste Kopfzeilen. Wichtig ist beides: dass die
Zeilen richtig gelesen werden UND dass ein fehlender Header als Hinweis gilt,
nicht als Schwachstelle.
"""

import os
import sys
import threading
import time

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import webcheck  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def test_header():
    print("Kopfzeilen: fehlend wird als Hinweis gemeldet, nicht als Lücke")
    nah = webcheck.bewerte_header({"Server": "nginx"}, mit_tls=True)
    fehler = 0
    fehler += pruefe("strict-transport-security" in nah["fehlend"], "HSTS als fehlend erkannt")
    fehler += pruefe(len(nah["hinweise"]) == 5, f"fuenf Hinweise ({len(nah['hinweise'])})")
    fehler += pruefe(all(h["schwere"] == "hinweis" for h in nah["hinweise"]),
                     "alle als Hinweis, keiner als Schwachstelle")

    ohne_tls = webcheck.bewerte_header({"Server": "nginx"}, mit_tls=False)
    fehler += pruefe("strict-transport-security" not in ohne_tls["fehlend"],
                     "ueber HTTP wird HSTS nicht beanstandet")

    voll = webcheck.bewerte_header({
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
    }, mit_tls=True)
    fehler += pruefe(voll["fehlend"] == [] and voll["hinweise"] == [],
                     "vollstaendige Kopfzeilen ergeben keinen Hinweis")
    return fehler


def test_titel_und_anmeldung():
    print("Titel und Anmeldemaske")
    fehler = 0
    fehler += pruefe(webcheck.titel("<html><title>FRITZ!Box 7590</title>") == "FRITZ!Box 7590",
                     "Titel gelesen")
    fehler += pruefe(webcheck.titel("<title>\n  Login\n  </title>") == "Login",
                     "Zeilenumbrueche entfernt")
    fehler += pruefe(len(webcheck.titel("<title>" + "x" * 300 + "</title>")) <= webcheck.MAX_TITEL,
                     "Titel begrenzt")
    fehler += pruefe(webcheck.hat_anmeldung('<input type="password" name="pw">'),
                     "Passwortfeld erkannt")
    fehler += pruefe(webcheck.hat_anmeldung("<input type=password>"), "auch ohne Anfuehrungszeichen")
    fehler += pruefe(not webcheck.hat_anmeldung("<p>Willkommen</p>"), "ohne Feld nichts erkannt")
    return fehler


def test_zertifikat():
    print("Zertifikat: Ablauf und Selbstsignierung")
    cert = {
        "notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 40 * 86400)),
        "issuer": ((("organizationName", "FRITZ!Box"),),),
        "subject": ((("commonName", "fritz.box"),),),
        "subjectAltName": (("DNS", "fritz.box"), ("IP Address", "192.0.2.1")),
    }
    b = webcheck.zertifikat_bewerten(cert)
    fehler = 0
    fehler += pruefe(b["tage_bis_ablauf"] in (39, 40), f"Restlaufzeit {b['tage_bis_ablauf']} Tage")
    fehler += pruefe(not b["selbstsigniert"], "nicht selbstsigniert (Aussteller != Inhaber)")
    fehler += pruefe(b["inhaber"] == "fritz.box" and "fritz.box" in b["sans"]
                     and "192.0.2.1" in b["sans"],
                     f"Inhaber und SAN gelesen: {b['sans']}")

    bald = dict(cert, notAfter=time.strftime("%b %d %H:%M:%S %Y GMT",
                                             time.gmtime(time.time() + 5 * 86400)))
    fehler += pruefe(webcheck.zertifikat_bewerten(bald)["laeuft_bald_ab"],
                     "bald ablaufend erkannt")

    selbst = dict(cert, issuer=cert["subject"])
    fehler += pruefe(webcheck.zertifikat_bewerten(selbst)["selbstsigniert"],
                     "selbstsigniert erkannt")
    return fehler


def test_der():
    print("Zertifikat aus DER-Bytes (der Weg, den der Pruefer nimmt)")
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime
    except ImportError:
        print("  ÜBERSPRUNGEN  cryptography fehlt")
        return 0

    schluessel = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "router.example")])
    jetzt = datetime.datetime.now(datetime.timezone.utc)
    zert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(schluessel.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(jetzt - datetime.timedelta(days=1))
            .not_valid_after(jetzt + datetime.timedelta(days=12))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("router.example")]), False)
            .sign(schluessel, hashes.SHA256()))
    der = zert.public_bytes(serialization.Encoding.DER)

    gelesen = webcheck.zertifikat_aus_der(der)
    fehler = 0
    fehler += pruefe(gelesen.get("lesbar") is True, f"lesbar (Grund: {gelesen.get('grund','')})")
    fehler += pruefe(gelesen.get("tage_bis_ablauf") in (11, 12),
                     f"Restlaufzeit {gelesen.get('tage_bis_ablauf')} Tage")
    fehler += pruefe(gelesen.get("selbstsigniert") is True, "selbstsigniert erkannt")
    fehler += pruefe("router.example" in gelesen.get("sans", []), f"SAN: {gelesen.get('sans')}")
    fehler += pruefe(webcheck.zertifikat_aus_der(b"kaputt").get("lesbar") is False,
                     "unbrauchbare Bytes ergeben lesbar=False, keine Ausnahme")
    return fehler


def test_echter_aufruf():
    print("Echter HTTP-Aufruf gegen einen lokalen Server")
    import http.server

    class Beantworter(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seite = (b"<html><head><title>Testgeraet</title></head>"
                     b"<body><input type='password'></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "Test/1.0")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(seite)))
            self.end_headers()
            self.wfile.write(seite)

        def log_message(self, format, *args):  # noqa: A002
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Beantworter)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        r = webcheck.pruefe("127.0.0.1", port, timeout=4)
    finally:
        server.shutdown()

    fehler = 0
    fehler += pruefe(r["erreichbar"], f"erreichbar (Fehler: {r['fehler']})")
    fehler += pruefe(r["http"]["status"] == 200, "Status 200")
    fehler += pruefe(r["http"]["titel"] == "Testgeraet", f"Titel: {r['http']['titel']}")
    fehler += pruefe(r["http"]["anmeldung"] is True, "Anmeldemaske erkannt")
    fehler += pruefe(r["http"]["server"] == "Test/1.0", "Server-Kopfzeile gelesen")
    fehler += pruefe("x-frame-options" not in r["http"]["fehlende_header"],
                     "vorhandener Header nicht als fehlend gemeldet")
    fehler += pruefe("content-security-policy" in r["http"]["fehlende_header"],
                     "fehlender Header gemeldet")
    return fehler


def test_nichts_erreichbar():
    print("Nichts erreichbar bleibt eine Meldung, keine Ausnahme")
    r = webcheck.pruefe("127.0.0.1", 9, timeout=1)
    return pruefe(not r["erreichbar"] and r["fehler"], f"Grund: {r['fehler'][:60]}")


def haupt():
    fehler = (test_header() + test_titel_und_anmeldung() + test_zertifikat() + test_der() +
              test_echter_aufruf() + test_nichts_erreichbar())
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
