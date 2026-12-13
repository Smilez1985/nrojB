"""portstand.py - der Portstand eines Hosts: offen, verschwunden, vergessen.

Warum eigene Datei: `actions/scanning.py` zieht nmap, pandas, netifaces und die
Rich-Oberflaeche mit. Diese Regel ist reine Arithmetik auf Mengen und muss ohne
diesen Ballast pruefbar bleiben -- der Test ruft sie auf, statt sie
nachzurechnen.

Befund 05.12.2026: netkb sammelte Ports mit `set.update` ein und konnte nur
wachsen. Die FRITZ!Box stand tagelang mit "139;445 offen" in der Datei, obwohl
sie beides seit dem 3.12. verweigert. Wer eine Massnahme ergreift und nachmisst,
bekam keine Antwort, weil der zweite Scan dem ersten nicht widersprechen konnte.
"""

from datetime import datetime


def _datum(text):
    try:
        return datetime.strptime(str(text).strip(), "%Y-%m-%d").date()
    except (ValueError, TypeError):
        return None


def ports_fortschreiben(alt, neu, geprueft, gedaechtnis, heute, tage=14):
    """Den Portstand eines Hosts fortschreiben.

    alt         was bisher in `Ports` stand (Menge von Port-Zeichenketten)
    neu         was dieser Scan offen gefunden hat
    geprueft    welche Ports dieser Lauf ueberhaupt angefasst hat
    gedaechtnis was in `Ports_weg` steht ("445@2026-12-03;139@2026-12-01")
    heute       Datum dieses Laufs, ISO ("2026-12-05")
    tage        nach wie vielen Tagen ein geschlossener Port vergessen wird

    Regeln:
      * `Ports` ist der Stand des letzten Scans, begrenzt auf das, was auch
        geprueft wurde. Ein Port ausserhalb des geprueften Bereichs bleibt
        stehen: Schweigen ist kein Beweis fuer "zu".
      * Ein gepruefter Port, der offen war und jetzt fehlt, wandert mit dem
        Datum der ersten Fehlmessung nach `Ports_weg`.
      * Oeffnet er sich wieder, verschwindet er aus `Ports_weg`.
      * Was aelter als `tage` ist, wird vergessen.

    Rueckgabe: (ports_str, weg_str), so wie sie in netkb.csv stehen.
    """
    alt = {str(p) for p in (alt or []) if str(p).strip()}
    neu = {str(p) for p in (neu or []) if str(p).strip()}
    geprueft = {str(p) for p in (geprueft or []) if str(p).strip()}
    heute_d = _datum(heute) or datetime.now().date()

    erinnert = {}
    for stueck in str(gedaechtnis or "").split(";"):
        stueck = stueck.strip()
        if not stueck or "@" not in stueck:
            continue
        port, _, wann = stueck.partition("@")
        tag = _datum(wann)
        if not port.strip() or tag is None:
            continue          # unlesbarer Eintrag: nicht raten, fallen lassen
        erinnert[port.strip()] = tag

    offen = neu & geprueft
    unbeobachtet = alt - geprueft
    verschwunden = (alt & geprueft) - offen

    for port in offen:
        erinnert.pop(port, None)            # wieder da - nichts mehr zu erinnern
    for port in verschwunden:
        erinnert.setdefault(port, heute_d)  # Datum der ersten Fehlmessung bleibt

    erinnert = {p: t for p, t in erinnert.items()
                if (heute_d - t).days <= tage and p not in offen}

    def _sortiere(werte):
        return sorted(werte, key=lambda x: (0, int(x)) if str(x).isdigit() else (1, str(x)))

    stand = unbeobachtet | offen
    weg = ";".join(f"{p}@{erinnert[p].isoformat()}" for p in _sortiere(erinnert))
    return ";".join(_sortiere(stand)), weg
