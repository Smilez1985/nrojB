#!/bin/bash
# Holt echte, oeffentlich zugaengliche Wortlisten (SecLists) als Testdaten.
#
# Aufruf:  bash tools/fetch-wordlists.sh [passwoerter] [benutzer]
#          Vorgabe: 400 Passwoerter, 50 Benutzer
#
# Zwei Dinge, die der Deckel muss:
#  1. Der Bruteforce rechnet users x passwords in 40 Threads ohne Grenze. Eine
#     volle Liste waere auf einem Zero 2 W tagelang unterwegs und wuerde ueberall
#     Konten sperren.
#  2. Nur die ersten n zu nehmen waere schlecht: bei einer Liste echter
#     Leak-Passwoerter stehen dort ausschliesslich "123456" und "qwerty" - also
#     genau das, was auf keinem echten Geraet steht. Deshalb bleiben die
#     Top-Treffer vorn (die sind statistisch die haeufigsten) und der Rest wird
#     deterministisch aus der ganzen Liste gemischt.
set -euo pipefail

LIMIT_P="${1:-400}"
LIMIT_U="${2:-50}"
TOP_KEEP=150          # so viele der echten Top-Treffer bleiben unveraendert
SEED=20261201         # fester Startwert: derselbe Lauf zieht dieselbe Stichprobe

NROJB_DIR="${NROJB_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
DICT="${NROJB_DIR}/data/input/dictionary"
BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master"
PASS_URL="$BASE/Passwords/Common-Credentials/Pwdb_top-100000.txt"
USER_URL="$BASE/Usernames/cirt-default-usernames.txt"
STAMP="$(date +%Y%m%d-%H%M)"

mkdir -p "$DICT"

holen() {  # url ziel
    curl -fsSL --max-time 180 "$1" -o "$2" || { echo "Download fehlgeschlagen: $1" >&2; return 1; }
    [ -s "$2" ] || { echo "Leere Datei: $2" >&2; return 1; }
}

echo "== Passwoerter"
TMP="$(mktemp)"
holen "$PASS_URL" "$TMP"
echo "   Quelle: $(wc -l < "$TMP") Eintraege"
cp "$TMP" "$DICT/passwords.full.txt"
[ -f "$DICT/passwords.txt" ] && cp "$DICT/passwords.txt" "$DICT/passwords.txt.$STAMP.bak"
python3 - "$TMP" "$DICT/passwords.txt" "$LIMIT_P" "$TOP_KEEP" "$SEED" <<'PY'
import random, sys
src, out, limit, top, seed = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
lines = [l.strip() for l in open(src, encoding="utf-8", errors="replace") if l.strip()]
head = lines[:top]
rest = lines[top:]
random.seed(seed)
random.shuffle(rest)
chosen = head + rest[:max(0, limit - len(head))]
with open(out, "w", encoding="utf-8") as fh:
    fh.write("\n".join(chosen) + "\n")
print(f"   Arbeitsdatei: {len(chosen)} Passwoerter ({len(head)} Top + {len(chosen)-len(head)} Stichprobe)")
PY
rm -f "$TMP"

echo "== Benutzernamen"
TMP="$(mktemp)"
holen "$USER_URL" "$TMP"
echo "   Quelle: $(wc -l < "$TMP") Eintraege"
[ -f "$DICT/users.txt" ] && cp "$DICT/users.txt" "$DICT/users.txt.$STAMP.bak"
grep -v '^[[:space:]]*$' "$TMP" | grep -v '^#' > "$DICT/users.full.txt"
rm -f "$TMP"
echo "   Quelle vollstaendig: $(wc -l < "$DICT/users.full.txt") Benutzer"

# Der Dienst laeuft als nrojb; wer das Skript mit sudo aufruft, hinterlaesst
# sonst root-Dateien mit 0600, die nrojb nicht lesen kann.
chown -R "${NROJB_OWNER:-nrojb}:${NROJB_OWNER:-nrojb}" "$DICT" 2>/dev/null || true
chmod 644 "$DICT"/*.txt "$DICT"/*.queue 2>/dev/null || true

echo
echo "== Erster Block (Rotation macht tools/next-batch.sh bei jedem Start)"
NROJB_DIR="$NROJB_DIR" bash "$(dirname "$0")/next-batch.sh" "${LIMIT_P:-200}" "${LIMIT_U:-20}" || true
echo
echo "Dateien: $DICT"
echo "  *.full.txt = ganze Listen, *.queue = was noch nicht dran war"
echo "Zum Wirksamwerden:  sudo systemctl restart nrojb"
