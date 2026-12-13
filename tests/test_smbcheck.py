"""SMB-Aushandlung: was aus der Antwort gelesen wird - und was daraus folgt.

Läuft ohne Testrahmen: python3 tests/test_smbcheck.py

Der Netzwerkteil braucht ein echtes SMB; geprüft wird deshalb die Auswertung fester
und selbst gebauter Antworten. Wichtig ist, dass die drei Lagen sicher unterschieden
werden (verlangt / möglich / keine) und dass Unsinn nicht als "keine Signierung"
durchgeht.
"""

import os
import struct
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import smbcheck  # noqa: E402


def pruefe(bedingung, text):
    print(('  OK   ' if bedingung else '  FEHLER ') + text)
    return 0 if bedingung else 1


def antwort(security_mode=0x01, dialekt=0x0210, status=0):
    """Eine SMB2-NEGOTIATE-Antwort bauen, wie ein Server sie schicken würde."""
    kopf = bytearray(64)
    kopf[0:4] = b"\xfeSMB"
    struct.pack_into("<H", kopf, 4, 64)
    struct.pack_into("<H", kopf, 12, 0)        # NEGOTIATE
    struct.pack_into("<I", kopf, 8, status)
    koerper = bytearray(6)
    struct.pack_into("<H", koerper, 0, 65)     # StructureSize der Antwort
    struct.pack_into("<H", koerper, 2, security_mode)
    struct.pack_into("<H", koerper, 4, dialekt)
    nutzlast = bytes(kopf) + bytes(koerper)
    return b"\x00" + len(nutzlast).to_bytes(3, "big") + nutzlast


def test_paket():
    print("Anfragepaket")
    paket = smbcheck._negotiate_paket()
    fehler = 0
    fehler += pruefe(paket[4:8] == b"\xfeSMB", "SMB2-Kennung im Paket")
    fehler += pruefe(int.from_bytes(paket[1:4], "big") == len(paket) - 4,
                     "Laengenfeld stimmt")
    fehler += pruefe(struct.unpack_from("<H", paket, 4 + 12)[0] == 0,
                     "Command ist NEGOTIATE")
    return fehler


def test_drei_lagen():
    print("Signierung: verlangt, moeglich, keine")
    fehler = 0
    verlangt = smbcheck.antwort_lesen(antwort(security_mode=0x03))
    fehler += pruefe(verlangt["signierung"] == "verlangt", f"0x03 -> {verlangt['signierung']}")
    moeglich = smbcheck.antwort_lesen(antwort(security_mode=0x01))
    fehler += pruefe(moeglich["signierung"] == "moeglich", f"0x01 -> {moeglich['signierung']}")
    keine = smbcheck.antwort_lesen(antwort(security_mode=0x00))
    fehler += pruefe(keine["signierung"] == "keine", f"0x00 -> {keine['signierung']}")
    fehler += pruefe(keine["dialekt"] == "2.1.0", f"Dialekt gelesen: {keine['dialekt']}")
    return fehler


def test_unsinn():
    print("Unsinn wird nicht als 'keine Signierung' ausgelegt")
    fehler = 0
    fehler += pruefe(smbcheck.antwort_lesen(b"")["fehler"], "leere Antwort ergibt einen Fehler")
    fehler += pruefe(smbcheck.antwort_lesen(b"x" * 10)["fehler"], "zu kurz ergibt einen Fehler")
    falsch = bytearray(antwort())
    falsch[4:8] = b"HTTP"
    fehler += pruefe("SMB2" in smbcheck.antwort_lesen(bytes(falsch))["fehler"],
                     "fremdes Protokoll wird erkannt")
    fehler += pruefe("Status" in smbcheck.antwort_lesen(antwort(status=0xC00000BB))["fehler"],
                     "Fehlerstatus wird genannt")
    return fehler


def test_befund():
    print("Folgerung je Lage")
    ok = smbcheck.befund({"erreichbar": True, "signierung": "verlangt"})
    moeglich = smbcheck.befund({"erreichbar": True, "signierung": "moeglich"})
    keine = smbcheck.befund({"erreichbar": True, "signierung": "keine"})
    fehler = 0
    fehler += pruefe(ok["schwere"] == "ok", "verlangt = in Ordnung")
    fehler += pruefe(moeglich["schwere"] == "hinweis" and "NTLM" in moeglich["text"],
                     "moeglich = Hinweis mit Begruendung")
    fehler += pruefe(keine["schwere"] == "hoch", "keine = hoch")
    fehler += pruefe(smbcheck.befund({"erreichbar": False}) is None,
                     "nicht erreichbar ergibt keinen Befund")
    return fehler


def test_lokal():
    print("Kein SMB auf einem geschlossenen Port")
    r = smbcheck.pruefe("127.0.0.1", 9, timeout=1)
    return pruefe(not r["erreichbar"] and r["fehler"], f"Grund: {r['fehler'][:50]}")


def haupt():
    fehler = test_paket() + test_drei_lagen() + test_unsinn() + test_befund() + test_lokal()
    print(f"\nBefunde: {fehler}")
    return 1 if fehler else 0


if __name__ == '__main__':
    sys.exit(haupt())
