#!/bin/bash
# Bjorn auf frischem DietPi / Raspberry Pi OS installieren.
# Aufruf auf dem Zielgeraet:  sudo bash install-bjorn.sh
#
# Annahmen: Debian bookworm (DietPi oder Raspberry Pi OS), Netz vorhanden,
# Nutzer "bjorn" existiert (oder wird angelegt), SPI frei.
set -euo pipefail

BJORN_USER="${BJORN_USER:-bjorn}"
BJORN_HOME="/home/${BJORN_USER}"
BJORN_DIR="${BJORN_HOME}/Bjorn"
REPO="${BJORN_REPO:-https://github.com/Smilez1985/Bjorn.git}"
BRANCH="${BJORN_BRANCH:-entwicklung}"
EPD="${EPD_TYPE:-epd2in13b_V4}"
PW_FILE="${BJORN_HOME}/bjorn-web-passwort.txt"

log() { printf '\n=== %s\n' "$*"; }
fail() { printf '\n!!! %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Bitte mit sudo starten."

log "1/9 Uhrzeit prüfen"
# Ohne richtige Zeit scheitern apt (TLS) und git (Zertifikate).
if ! timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes; then
    systemctl enable --now systemd-timesyncd 2>/dev/null || true
    systemctl restart systemd-timesyncd 2>/dev/null || true
fi
echo "Systemzeit: $(date -Is)"

log "2/9 Benutzer ${BJORN_USER}"
if ! id "${BJORN_USER}" >/dev/null 2>&1; then
    adduser --disabled-password --gecos "" "${BJORN_USER}"
    echo "Benutzer angelegt. Passwort setzen mit: passwd ${BJORN_USER}"
fi

log "3/9 SPI und I2C einschalten"
# DietPi und Raspberry Pi OS legen die Boot-Konfiguration an verschiedenen Orten ab.
for CFG in /boot/firmware/config.txt /boot/config.txt; do
    [ -f "$CFG" ] || continue
    grep -q '^dtparam=spi=on' "$CFG" || echo 'dtparam=spi=on' >> "$CFG"
    grep -q '^dtparam=i2c_arm=on' "$CFG" || echo 'dtparam=i2c_arm=on' >> "$CFG"
    echo "  ${CFG}: spi + i2c gesetzt"
done
usermod -a -G spi,gpio,i2c "${BJORN_USER}" 2>/dev/null || true

log "4/9 DietPi-Ramlog abschalten (sonst sind die Bjorn-Logs nach dem Neustart weg)"
if [ -f /etc/fstab ] && grep -qE '^[^#].*/var/log\s+tmpfs' /etc/fstab; then
    sed -i -E 's|^([^#].*/var/log\s+tmpfs.*)$|#\1  # Bjorn: Logs muessen Neustarts ueberleben|' /etc/fstab
    echo "  /var/log aus dem tmpfs genommen (greift nach dem naechsten Neustart)"
fi

log "5/9 Systempakete"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    git python3 python3-venv python3-dev python3-pip build-essential \
    libffi-dev libssl-dev libjpeg-dev zlib1g-dev libopenjp2-7 lsof \
    nmap smbclient fonts-dejavu-core ca-certificates curl \
    logrotate iproute2 freerdp3-x11 \
    python3-lgpio python3-spidev python3-gpiozero

log "6/9 Quelltext holen (${BRANCH})"
if [ -d "${BJORN_DIR}/.git" ]; then
    git -C "${BJORN_DIR}" fetch --all --prune
    git -C "${BJORN_DIR}" checkout "${BRANCH}"
    git -C "${BJORN_DIR}" pull --ff-only
else
    rm -rf "${BJORN_DIR}"
    sudo -u "${BJORN_USER}" git clone --branch "${BRANCH}" "${REPO}" "${BJORN_DIR}"
fi
chown -R "${BJORN_USER}:${BJORN_USER}" "${BJORN_DIR}"
echo "  Stand: $(git -C "${BJORN_DIR}" log --oneline -1)"

log "7/9 Python-Umgebung"
if [ ! -x "${BJORN_DIR}/venv/bin/python" ]; then
    # --system-site-packages: der EPD-Treiber holt sich gpiozero/spidev/lgpio
    # als Distributionspakete. Ohne diesen Schalter fehlen sie im venv und der
    # Anzeige-Start stirbt mit ModuleNotFoundError.
    sudo -u "${BJORN_USER}" python3 -m venv --system-site-packages "${BJORN_DIR}/venv"
fi
sudo -u "${BJORN_USER}" "${BJORN_DIR}/venv/bin/pip" install --upgrade pip wheel -q
# Zwei Gruende, die Pins aus requirements.txt hier nicht zu verwenden:
# RPi.GPIO baut gegen aktuelle Kernel nicht mehr (lgpio/gpiozero decken es ab),
# und auf Debian 13 ist Python 3.13 - Pillow 9.4.0 hat dafuer kein Wheel und
# laesst sich nicht uebersetzen. Also nach Namen installieren, nicht nach Pin.
grep -v '^RPi.GPIO' "${BJORN_DIR}/requirements.txt" \
    | sed -E 's/[<>=!~].*$//' | grep -v '^$' > /tmp/bjorn-req.txt
echo "  Pakete: $(tr '\n' ' ' < /tmp/bjorn-req.txt)"
sudo -u "${BJORN_USER}" "${BJORN_DIR}/venv/bin/pip" install -q -r /tmp/bjorn-req.txt

log "8/9 Konfiguration"
CFG="${BJORN_DIR}/config/shared_config.json"
if [ -f "$CFG" ]; then
    python3 - "$CFG" "$EPD" "$PW_FILE" <<'PY'
import json, secrets, sys
cfg_path, epd, pw_path = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.load(open(cfg_path))
cfg["epd_type"] = epd
cfg.setdefault("web_auth_enabled", True)
cfg.setdefault("web_auth_user", "bjorn")
if not cfg.get("web_auth_password"):
    pw = secrets.token_urlsafe(12)
    cfg["web_auth_password"] = pw
    open(pw_path, "w").write(pw + "\n")
    print(f"  Passwort erzeugt, abgelegt in {pw_path}")
else:
    print("  Passwort war schon gesetzt, unveraendert")
json.dump(cfg, open(cfg_path, "w"), indent=4)
print(f"  epd_type = {cfg['epd_type']}")
PY
    chown "${BJORN_USER}:${BJORN_USER}" "$CFG"
    [ -f "$PW_FILE" ] && chmod 600 "$PW_FILE" && chown "${BJORN_USER}:${BJORN_USER}" "$PW_FILE"
else
    echo "  WARNUNG: ${CFG} fehlt - startet Bjorn einmal, dann erneut ausfuehren."
fi

log "9/9 Dienst"
# Der Dienst schreibt seinen Ausgang in das Datenverzeichnis, nicht ins
# Systemlog. Auf DietPi liegt /var/log im RAM; dort waere der Ausgang nach
# dem Neustart weg. journalctl -u bjorn funktioniert zusaetzlich weiter.
install -d -o "${BJORN_USER}" -g "${BJORN_USER}" "${BJORN_DIR}/data/logs"
cat > /etc/systemd/system/bjorn.service <<UNIT
[Unit]
Description=Bjorn E-Ink Display Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${BJORN_USER}
Group=${BJORN_USER}
WorkingDirectory=${BJORN_DIR}
# Jeder Dienststart zieht den naechsten zufaelligen Block aus den Listen.
# Das Minus davor: fehlen die Listen, startet Bjorn trotzdem.
ExecStartPre=-${BJORN_DIR}/tools/next-batch.sh
ExecStart=${BJORN_DIR}/venv/bin/python ${BJORN_DIR}/Bjorn.py
Restart=on-failure
RestartSec=10
Environment="PYTHONUNBUFFERED=1"
# iwgetid liegt in /usr/sbin; ohne diesen Pfad meldet die Anzeige kein WLAN.
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
StandardOutput=append:${BJORN_DIR}/data/logs/service.log
StandardError=append:${BJORN_DIR}/data/logs/service.log

[Install]
WantedBy=multi-user.target
UNIT

# Ohne Deckel waechst die Datei unbegrenzt. 5 MB x 2 wie bei den Modullogs.
cat > /etc/logrotate.d/bjorn <<ROTATE
${BJORN_DIR}/data/logs/service.log {
    su ${BJORN_USER} ${BJORN_USER}
    size 5M
    rotate 2
    missingok
    notifempty
    copytruncate
}
ROTATE
systemctl daemon-reload
systemctl enable bjorn.service
systemctl restart bjorn.service
sleep 8
systemctl --no-pager --lines=15 status bjorn.service || true

cat <<SUMMARY

Fertig.
  Quelltext : ${BJORN_DIR}  (${BRANCH})
  Panel     : ${EPD}
  Web-Login : bjorn / $(cat ${PW_FILE} 2>/dev/null || echo '(kein Passwort gesetzt)')
  Oberflaeche: http://$(hostname -I | awk '{print $1}'):8000

Wireless-Passwort im Web-UI nur setzen, wenn du es brauchst -
jede Anmeldung ist Pflicht, auch aus dem eigenen Netz.
SUMMARY
