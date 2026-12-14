#!/usr/bin/env python3
"""reaction.py - Vorschläge ansehen und entscheiden. Ausgeführt wird nichts.

Aufruf auf dem Gerät (im venv des Dienstes):
    venv/bin/python tools/reaction.py            # offene Vorschläge
    venv/bin/python tools/reaction.py --alle     # auch entschiedene
    venv/bin/python tools/reaction.py --neu      # Vorschläge aus dem letzten Prüferlauf bauen
    venv/bin/python tools/reaction.py --frei  <id> [--grund "…"]
    venv/bin/python tools/reaction.py --ab    <id> [--grund "…"]
    venv/bin/python tools/reaction.py --frage <id> [--grund "…"]

Eine Freigabe schreibt nur die Entscheidung fest. Es gibt in diesem Zweig
keinen Code, der etwas ausführt (Design §10b).
"""

import argparse
import json
import os
import sys

WURZEL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, WURZEL)

import reaction  # noqa: E402


def pruefer_stand():
    try:
        import checker
        return checker.lesen()
    except Exception:
        return None


def zeige(vorschlaege, ausfuehrlich=False):
    if not vorschlaege:
        print("Keine offenen Vorschläge.")
        return
    for v in vorschlaege:
        print(f"\n[{v['id']}] {v.get('ziel')}  ({v.get('problem')})  "
              f"vorgeschlagen {v.get('stand','?')[:16]}, gültig bis {v.get('faellig','?')[:10]}")
        print(f"  WAS      {v.get('was','')}")
        print(f"  WARUM    {v.get('warum','')}")
        print(f"  WIRKUNG  {v.get('wirkung','')}")
        print(f"  RÜCKWEG  {v.get('rueckweg','')}")
        print(f"  RISIKO   {v.get('risiko','')}")


def main(argv=None):
    wahl = argparse.ArgumentParser(description="Heiler-Vorschläge ansehen und entscheiden")
    wahl.add_argument("--neu", action="store_true", help="Vorschläge aus dem letzten Prüferlauf bauen")
    wahl.add_argument("--alle", action="store_true", help="auch entschiedene Vorschläge zeigen")
    wahl.add_argument("--json", action="store_true", help="Rohdaten ausgeben")
    wahl.add_argument("--frei", metavar="ID")
    wahl.add_argument("--ab", metavar="ID")
    wahl.add_argument("--frage", metavar="ID")
    wahl.add_argument("--grund", default="")
    args = wahl.parse_args(argv)

    if args.neu:
        daten = reaction.sammle(pruefer_stand())
        reaction.speichern(daten)
        print(f"Aus dem Prüferstand {daten.get('stand')}: "
              f"{len(daten.get('vorschlaege') or [])} offene Vorschläge.")
        return 0

    daten = reaction.laden()

    if args.frei or args.ab or args.frage:
        kennung = args.frei or args.ab or args.frage
        entscheidung = ("freigegeben" if args.frei else
                        "abgelehnt" if args.ab else "rueckfrage")
        try:
            vorschlag = reaction.entscheiden(daten, kennung, entscheidung, args.grund)
        except KeyError as fehler:
            print(fehler, file=sys.stderr)
            return 1
        reaction.speichern(daten)
        print(f"[{vorschlag['id']}] {vorschlag.get('ziel')} -> {entscheidung}"
              + (f" ({args.grund})" if args.grund else ""))
        print("Festgehalten. Ausgeführt wurde nichts - dafür gibt es (noch) keinen Weg.")
        return 0

    if args.json:
        print(json.dumps(daten, ensure_ascii=False, indent=1))
        return 0

    zeige([v for v in daten.get("vorschlaege") or []
           if args.alle or v.get("zustand") == "vorgeschlagen"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
