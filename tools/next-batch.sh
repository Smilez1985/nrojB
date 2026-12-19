#!/bin/bash
# Nimmt bei jedem Dienststart den naechsten zufaelligen Block aus den Listen.
#
# Warum: eine volle Liste in einem Lauf ist auf einem Pi Zero 2 W tagelang
# unterwegs und sperrt unterwegs Konten. Ein fester Ausschnitt (immer die ersten
# n) testet dagegen ewig dieselben Kandidaten.
#
# Loesung: die vollstaendigen Listen werden einmal gemischt und als Warteschlange
# gefuehrt. Jeder Lauf zieht den naechsten Block und legt ihn zurueck ans Ende,
# wenn die Schlange leer ist. Damit kommt jeder Eintrag einmal dran, die
# Reihenfolge ist bei jedem Lauf eine andere, und kein Lauf dauert laenger als
# der Block.
#
# Aufruf:  bash tools/next-batch.sh [passwoerter] [benutzer]
#          Vorgabe: 200 Passwoerter, 20 Benutzer
set -euo pipefail

BATCH_P="${1:-${BATCH_P:-200}}"
BATCH_U="${2:-${BATCH_U:-20}}"
NROJB_DIR="${NROJB_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
DICT="${NROJB_DIR}/data/input/dictionary"

[ -s "$DICT/passwords.full.txt" ] || { echo "passwords.full.txt fehlt - erst tools/fetch-wordlists.sh laufen lassen" >&2; exit 1; }

python3 - "$DICT" "$BATCH_P" "$BATCH_U" <<'PY'
import os, random, sys

dict_dir, batch_p, batch_u = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])

def rotate(full_name, queue_name, work_name, batch, label):
    full_path = os.path.join(dict_dir, full_name)
    queue_path = os.path.join(dict_dir, queue_name)
    work_path = os.path.join(dict_dir, work_name)

    with open(full_path, encoding="utf-8", errors="replace") as fh:
        full = [line.strip() for line in fh if line.strip()]
    if not full:
        print(f"{label}: Quelle leer, nichts zu tun", file=sys.stderr)
        return

    queue = []
    if os.path.exists(queue_path):
        with open(queue_path, encoding="utf-8", errors="replace") as fh:
            queue = [line.strip() for line in fh if line.strip()]

    batch = min(batch, len(full))
    taken = []

    # Reicht die Schlange nicht, wird der Rest aus der ganzen Liste gemischt.
    # Dabei darf nichts doppelt in denselben Block: sonst testet ein Lauf
    # denselben Kandidaten zweimal und einen anderen gar nicht.
    while len(taken) < batch:
        if not queue:
            queue = full[:]
            random.SystemRandom().shuffle(queue)
            if taken:
                bereits = set(taken)
                queue = [item for item in queue if item not in bereits]
                if not queue:
                    break
        need = batch - len(taken)
        taken.extend(queue[:need])
        queue = queue[need:]

    with open(work_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(taken) + "\n")
    with open(queue_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(queue) + "\n")

    rest = len(queue)
    durch = len(full) - rest
    print(f"{label}: {len(taken)} im Block, {rest} warten, {durch}/{len(full)} im Umlauf gewesen")

rotate("passwords.full.txt", "passwords.queue", "passwords.txt", batch_p, "Passwoerter")
if os.path.exists(os.path.join(dict_dir, "users.full.txt")):
    rotate("users.full.txt", "users.queue", "users.txt", batch_u, "Benutzer")
PY

P=$(wc -l < "$DICT/passwords.txt" 2>/dev/null || echo 0)
U=$(wc -l < "$DICT/users.txt" 2>/dev/null || echo 0)
echo "Kombinationen in diesem Lauf: $((P * U))"
