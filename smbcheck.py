"""smbcheck.py - SMB aushandeln und die Signierung lesen. Ohne Anmeldung.

Ein SMB2-NEGOTIATE ist das, was ein Client als Erstes schickt, bevor irgendein
Konto im Spiel ist. Er sagt, welche Dialekte man spricht; die Antwort sagt, ob der
Server Signierung *kann* und ob er sie *verlangt*. Mehr nicht - keine Sitzung,
keine Anmeldung, kein Freigabezugriff.

Warum das zählt: Seit Windows 11 24H2 / Server 2025 ist Signierung für alle
Verbindungen Pflicht. Ein SMB-Server im Heimnetz, der sie nicht verlangt, ist damit
kein Graubereich mehr - und NTLM-Relay ist der realistische Angriff im eigenen Netz,
kein Software-Exploit.

Gelesen wird nur das Feld `SecurityMode` der Antwort:
    Bit 0  Signierung wird unterstützt
    Bit 1  Signierung ist verpflichtend
"""

import socket
import struct

STANDARD_PORT = 445
MAX_ANTWORT = 64 * 1024


def _negotiate_paket():
    """Ein SMB2-NEGOTIATE mit den Dialekten, die heute üblich sind."""
    # 3.1.1 (0x0311) verlangt Negotiate-Kontexte; ohne sie antwortet ein sauberer
    # Server mit STATUS_INVALID_PARAMETER. Fuer die Signierung reicht 3.0.2.
    dialekte = [0x0202, 0x0210, 0x0300, 0x0302]

    # SMB2-Kopf, Feld fuer Feld an der Stelle, die die Spezifikation nennt:
    #   0 Protokoll, 4 StructureSize, 6 CreditCharge, 8 Status,
    #   12 Command, 14 CreditRequest, 16 Flags, 20 NextCommand,
    #   24 MessageId (8 Byte), 32 ProcessId, 36 TreeId, 40 SessionId, 48 Signatur
    kopf = bytearray(64)
    kopf[0:4] = b"\xfeSMB"
    struct.pack_into("<H", kopf, 4, 64)       # StructureSize
    struct.pack_into("<H", kopf, 6, 1)        # CreditCharge
    struct.pack_into("<H", kopf, 12, 0)       # Command = NEGOTIATE
    struct.pack_into("<H", kopf, 14, 1)       # CreditRequest
    struct.pack_into("<Q", kopf, 24, 0)       # MessageId
    struct.pack_into("<I", kopf, 32, 0xFEFF)  # ProcessId

    # 36 Byte Grundkoerper, danach die Dialektliste - der Puffer muss beides fassen.
    koerper = bytearray(36 + len(dialekte) * 2)
    struct.pack_into("<H", koerper, 0, 36)             # StructureSize
    struct.pack_into("<H", koerper, 2, len(dialekte))  # DialectCount
    struct.pack_into("<H", koerper, 4, 0x0001)         # SecurityMode: signing enabled
    struct.pack_into("<I", koerper, 8, 0)              # Capabilities
    koerper[12:28] = bytes(16)                         # ClientGuid
    for i, dialekt in enumerate(dialekte):
        struct.pack_into("<H", koerper, 36 + i * 2, dialekt)

    nutzlast = bytes(kopf) + bytes(koerper)
    # NetBIOS-Session-Header: 1 Byte Typ + 3 Byte Laenge
    return b"\x00" + len(nutzlast).to_bytes(3, "big") + nutzlast


def antwort_lesen(roh):
    """Aus der Antwort den SecurityMode und den gewählten Dialekt ziehen.

    Rückgabe: {"security_mode": int, "signierung": "verlangt"|"moeglich"|"keine",
               "dialekt": "3.1.1"|..., "fehler": ""}
    """
    ergebnis = {"security_mode": None, "signierung": "unbekannt", "dialekt": None,
                "fehler": ""}
    if not roh or len(roh) < 4 + 64 + 4:
        ergebnis["fehler"] = "Antwort zu kurz"
        return ergebnis
    laenge = int.from_bytes(roh[1:4], "big")
    if laenge + 4 > len(roh):
        ergebnis["fehler"] = f"Antwort unvollständig ({len(roh)} von {laenge + 4})"
        return ergebnis

    nutzlast = roh[4:]
    if nutzlast[0:4] != b"\xfeSMB":
        ergebnis["fehler"] = "keine SMB2-Antwort"
        return ergebnis

    status = struct.unpack_from("<I", nutzlast, 8)[0]
    if status != 0:
        ergebnis["fehler"] = f"SMB-Status 0x{status:08x}"
        return ergebnis

    # Antwortkoerper ab 64: StructureSize(2), SecurityMode(2), Dialekt(2)
    koerper = nutzlast[64:]
    if len(koerper) < 4:
        ergebnis["fehler"] = "Antwortkoerper fehlt"
        return ergebnis
    modus = struct.unpack_from("<H", koerper, 2)[0]
    ergebnis["security_mode"] = modus
    if modus & 0x02:
        ergebnis["signierung"] = "verlangt"
    elif modus & 0x01:
        ergebnis["signierung"] = "moeglich"
    else:
        ergebnis["signierung"] = "keine"

    if len(koerper) >= 6:
        dialekt = struct.unpack_from("<H", koerper, 4)[0]
        ergebnis["dialekt"] = f"{dialekt >> 8}.{(dialekt >> 4) & 0xF}.{dialekt & 0xF}"
    return ergebnis


def pruefe(host, port=STANDARD_PORT, timeout=4):
    """SMB aushandeln und die Signierung lesen. Nie eine Ausnahme nach außen."""
    ergebnis = {"host": host, "port": port, "erreichbar": False, "fehler": "",
                "security_mode": None, "signierung": "unbekannt", "dialekt": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as verbindung:
            verbindung.sendall(_negotiate_paket())
            # TCP liefert, was gerade da ist: erst den NetBIOS-Kopf lesen, dann
            # genau die angekuendigte Laenge - ein einzelnes recv() war zu kurz.
            roh = b""
            while len(roh) < 4:
                stueck = verbindung.recv(4 - len(roh))
                if not stueck:
                    break
                roh += stueck
            if len(roh) == 4:
                erwartet = int.from_bytes(roh[1:4], "big") + 4
                while len(roh) < erwartet:
                    stueck = verbindung.recv(min(65536, erwartet - len(roh)))
                    if not stueck:
                        break
                    roh += stueck
    except (socket.timeout, TimeoutError):
        ergebnis["fehler"] = "Zeitüberschreitung"
        return ergebnis
    except OSError as fehler:
        ergebnis["fehler"] = str(fehler)[:80]
        return ergebnis
    except Exception as fehler:            # noqa: BLE001 - nie abstürzen
        ergebnis["fehler"] = str(fehler)[:80]
        return ergebnis

    gelesen = antwort_lesen(roh)
    ergebnis.update(gelesen)
    ergebnis["erreichbar"] = not gelesen.get("fehler")
    return ergebnis


def befund(ergebnis):
    """Was daraus folgt - als Hinweis formuliert, nicht als Schwachstelle."""
    if not (ergebnis or {}).get("erreichbar"):
        return None
    signierung = ergebnis.get("signierung")
    if signierung == "verlangt":
        return {"schwere": "ok",
                "text": "SMB verlangt Signierung - NTLM-Relay ist damit ausgeschlossen."}
    if signierung == "moeglich":
        return {"schwere": "hinweis",
                "text": ("SMB kann Signierung, verlangt sie aber nicht. Ein Gerät im "
                         "Netz kann sich dazwischensetzen und Anmeldungen übernehmen "
                         "(NTLM-Relay). Seit Windows 11 24H2 ist Signierung Pflicht - "
                         "der Server hier bleibt dahinter zurück.")}
    return {"schwere": "hoch",
            "text": ("SMB kann keine Signierung. Anmeldungen an dieser Freigabe "
                     "lassen sich im Netz abfangen und weiterverwenden.")}
