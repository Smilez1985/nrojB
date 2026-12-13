"""nsecheck.py - nmaps sichere Skripte als Messung, nicht als Urteil.

Es gibt Protokolle, an denen andere fünfzehn Jahre gearbeitet haben. SSH ist
das beste Beispiel: nmaps `ssh2-enum-algos` liest die Algorithmenlisten eines
Servers aus dem ersten Aushandeln - ohne Anmeldung, ohne Nutzlast. Das selbst
nachzubauen waere Wochen Arbeit fuer ein Ergebnis, das schlechter ist.

Zwei Regeln, die aus dem Design folgen (§9b):

  * **Nur Kategorie `safe`.** Kein `vuln`, kein `brute`. Was hier laeuft, ist
    ein Aushandeln, kein Angriff.
  * **Die Ausgabe ist eine Messung, die Formulierung ist unsere.** Meldet ein
    Skript "vulnerable", wird das zitiert, nicht uebernommen.

Was hier NICHT passiert: nmap wird mit fester Skriptliste aufgerufen, das XML
gelesen und in Zeilen uebersetzt. Ein fehlendes Skript oder ein fehlendes nmap
ist ein Befund, kein Schweigen.
"""

import shutil
import subprocess
import xml.etree.ElementTree as ET

STANDARD_PORT = 22
SKRIPTE = ("ssh2-enum-algos",)

# Algorithmen, die heute als schwach gelten. Kurz gehalten und begruendet:
# SHA-1 in KEX und Signaturen (Terrapin, SHAttered), CBC-Modi (Padding-Orakel),
# arcfour/3des/des (gebrochen bzw. zu kurz), MD5-MACs.
SCHWACHE = {
    "kex_algorithms": {
        "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1", "rsa1024-sha1",
    },
    "server_host_key_algorithms": {"ssh-dss", "ssh-rsa"},
    "encryption_algorithms": {
        "3des-cbc", "des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour",
        "arcfour128", "arcfour256", "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "rijndael-cbc@lysator.liu.se", "none",
    },
    "mac_algorithms": {
        "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
        "umac-64@openssh.com", "none",
    },
}
KEX_STRICT = "kex-strict-s-v00@openssh.com"

LESBARE_NAMEN = {
    "kex_algorithms": "Schlüsselaustausch",
    "server_host_key_algorithms": "Hostschlüssel",
    "encryption_algorithms": "Verschlüsselung",
    "mac_algorithms": "Nachrichten-Authentisierung",
}


def werkzeug_da():
    """Ist nmap da? Fehlen ist ein Befund, kein stiller Ausfall."""
    return shutil.which("nmap") is not None


def befehl(host, port=STANDARD_PORT, skripte=SKRIPTE):
    """Die Kommandozeile, Zeichen fuer Zeichen nachpruefbar (auch im Test)."""
    return ["nmap", "-Pn", "-n", "-T3", "-p", str(port),
            "--script", ",".join(skripte),
            "--script-timeout", "20s", "--host-timeout", "60s",
            "-oX", "-", host]


def ausfuehren(host, port=STANDARD_PORT, skripte=SKRIPTE, timeout=90):
    """nmap starten. Nie eine Ausnahme nach aussen."""
    ergebnis = {"ok": False, "xml": "", "fehler": ""}
    if not werkzeug_da():
        ergebnis["fehler"] = "nmap nicht installiert"
        return ergebnis
    try:
        lauf = subprocess.run(befehl(host, port, skripte), capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        ergebnis["fehler"] = "Zeitüberschreitung"
        return ergebnis
    except OSError as fehler:
        ergebnis["fehler"] = str(fehler)[:80]
        return ergebnis
    if lauf.returncode != 0:
        ergebnis["fehler"] = (lauf.stderr or "nmap endete mit Fehler").strip()[:120]
        return ergebnis
    ergebnis["ok"] = True
    ergebnis["xml"] = lauf.stdout
    return ergebnis


def auswerten(xml_text):
    """Aus dem XML die Tabellen je Skript ziehen: {skript: {tabelle: [werte]}}."""
    ergebnis = {"skripte": {}, "fehler": ""}
    if not xml_text or "<nmaprun" not in xml_text:
        ergebnis["fehler"] = "keine nmap-Ausgabe"
        return ergebnis
    try:
        baum = ET.fromstring(xml_text)
    except ET.ParseError as fehler:
        ergebnis["fehler"] = f"XML unlesbar: {fehler}"[:100]
        return ergebnis

    # Skripte haengen je nach Art am Port oder am Host.
    for knoten in baum.iter():
        if knoten.tag != "script":
            continue
        name = knoten.get("id") or ""
        tabellen = {}
        for tabelle in knoten.findall("table"):
            schluessel = tabelle.get("key") or ""
            tabellen[schluessel] = [(e.text or "").strip()
                                    for e in tabelle.findall("elem")]
        ergebnis["skripte"][name] = tabellen
    return ergebnis


def pruefe(host, port=STANDARD_PORT, timeout=90):
    """Ein SSH-Dienst, eine Messung. Ergebnis als Dict."""
    ergebnis = {"host": host, "port": port, "erreichbar": False, "fehler": "",
                "algos": {}, "skripte": [], "werkzeug": werkzeug_da()}
    lauf = ausfuehren(host, port, timeout=timeout)
    if not lauf["ok"]:
        ergebnis["fehler"] = lauf["fehler"] or "nmap ohne Ausgabe"
        return ergebnis
    gelesen = auswerten(lauf["xml"])
    if gelesen["fehler"]:
        ergebnis["fehler"] = gelesen["fehler"]
        return ergebnis
    ergebnis["skripte"] = sorted(gelesen["skripte"])
    algo = gelesen["skripte"].get("ssh2-enum-algos")
    if algo is None:
        ergebnis["fehler"] = "Skript ssh2-enum-algos hat nichts geliefert"
        return ergebnis
    ergebnis["erreichbar"] = True
    ergebnis["algos"] = algo
    return ergebnis


def befunde(ergebnis):
    """Was daraus folgt - als Zeilen, die ein Mensch lesen kann."""
    ergebnis = ergebnis or {}
    if not ergebnis.get("werkzeug", werkzeug_da()):
        return [{"pruefung": "ssh", "schwere": "hinweis",
                 "text": ("nmap ist nicht installiert - die SSH-Algorithmen wurden "
                          "nicht geprüft. Fehlen ist nicht sauber.")}]
    if not ergebnis.get("erreichbar"):
        return [{"pruefung": "ssh", "schwere": "hinweis",
                 "text": ("Port 22 war offen, die Algorithmen liessen sich aber nicht "
                          "auslesen: " + (ergebnis.get("fehler") or "ohne Angabe") +
                          " - geprüft wurde nichts.")}]

    algos = ergebnis.get("algos") or {}
    zeilen = []
    schwach = []
    for tabelle, verboten in SCHWACHE.items():
        for wert in algos.get(tabelle) or []:
            if wert in verboten:
                schwach.append(f"{LESBARE_NAMEN.get(tabelle, tabelle)}: {wert}")
    if schwach:
        zeilen.append({"pruefung": "ssh", "schwere": "hinweis",
                       "text": ("Der SSH-Dienst bietet Algorithmen an, die als gebrochen "
                                "gelten (" + "; ".join(schwach) + "). Ein Netz, das "
                                "mitliest, kann die Sitzung damit entschlüsseln oder "
                                "sich dazwischenschalten.")})

    kex = algos.get("kex_algorithms") or []
    if kex and KEX_STRICT not in kex:
        zeilen.append({"pruefung": "ssh", "schwere": "hinweis",
                       "text": ("Kein strict-kex (Terrapin-Schutz) ausgehandelt - ein "
                                "Angreifer im Netz kann Bytes in die Sitzung schieben, "
                                "bevor die Verschlüsselung greift.")})

    if not zeilen:
        zeilen.append({"pruefung": "ssh", "schwere": "ok",
                       "text": ("SSH bietet nur aktuelle Algorithmen an und beherrscht "
                                "strict-kex (Terrapin-Schutz).")})
    return zeilen
