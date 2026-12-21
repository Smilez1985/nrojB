#!/bin/bash
# nrojb auf frischem DietPi / Raspberry Pi OS installieren.
# Aufruf auf dem Zielgeraet:  sudo bash install-nrojb.sh
#
# Annahmen: Debian bookworm (DietPi oder Raspberry Pi OS), Netz vorhanden,
# Nutzer "nrojb" existiert (oder wird angelegt), SPI frei.
set -euo pipefail

NROJB_USER="${NROJB_USER:-nrojb}"
NROJB_HOME="/home/${NROJB_USER}"
NROJB_DIR="${NROJB_HOME}/nrojb"
REPO="${NROJB_REPO:-https://github.com/Smilez1985/nrojB.git}"
BRANCH="${NROJB_BRANCH:-main}"
EPD="${EPD_TYPE:-epd2in13b_V4}"
PW_FILE="${NROJB_HOME}/nrojb-web-password.txt"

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

log "2/9 Benutzer ${NROJB_USER}"
if ! id "${NROJB_USER}" >/dev/null 2>&1; then
    adduser --disabled-password --gecos "" "${NROJB_USER}"
    echo "Benutzer angelegt. Passwort setzen mit: passwd ${NROJB_USER}"
fi

log "3/9 SPI und I2C einschalten"
# DietPi und Raspberry Pi OS legen die Boot-Konfiguration an verschiedenen Orten ab.
for CFG in /boot/firmware/config.txt /boot/config.txt; do
    [ -f "$CFG" ] || continue
    grep -q '^dtparam=spi=on' "$CFG" || echo 'dtparam=spi=on' >> "$CFG"
    grep -q '^dtparam=i2c_arm=on' "$CFG" || echo 'dtparam=i2c_arm=on' >> "$CFG"
    echo "  ${CFG}: spi + i2c gesetzt"
done
usermod -a -G spi,gpio,i2c "${NROJB_USER}" 2>/dev/null || true

log "4/9 DietPi-Ramlog abschalten (sonst sind die nrojb-Logs nach dem Neustart weg)"
if [ -f /etc/fstab ] && grep -qE '^[^#].*/var/log\s+tmpfs' /etc/fstab; then
    sed -i -E 's|^([^#].*/var/log\s+tmpfs.*)$|#\1  # nrojb: Logs muessen Neustarts ueberleben|' /etc/fstab
    echo "  /var/log aus dem tmpfs genommen (greift nach dem naechsten Neustart)"
fi

log "5/9 Systempakete"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    git python3 python3-venv python3-dev python3-pip build-essential \
    libffi-dev libssl-dev libjpeg-dev zlib1g-dev libopenjp2-7 lsof \
    nmap smbclient snmp fonts-dejavu-core ca-certificates curl \
    logrotate iproute2 freerdp3-x11 \
    python3-lgpio python3-spidev python3-gpiozero

log "6/9 Quelltext holen (${BRANCH})"
if [ -d "${NROJB_DIR}/.git" ]; then
    git -C "${NROJB_DIR}" fetch --all --prune
    git -C "${NROJB_DIR}" checkout "${BRANCH}"
    git -C "${NROJB_DIR}" pull --ff-only
else
    rm -rf "${NROJB_DIR}"
    sudo -u "${NROJB_USER}" git clone --branch "${BRANCH}" "${REPO}" "${NROJB_DIR}"
fi
chown -R "${NROJB_USER}:${NROJB_USER}" "${NROJB_DIR}"
# Die Version im Repo-Root ist die Wahrheit; der Installer stempelt sie ins System.
install -m 644 "${NROJB_DIR}/VERSION" /etc/nrojb-version 2>/dev/null || true
echo "  Stand: $(git -C "${NROJB_DIR}" log --oneline -1) (Version $(cat "${NROJB_DIR}/VERSION" 2>/dev/null || echo unbekannt))"

log "7/9 Python-Umgebung"
if [ ! -x "${NROJB_DIR}/venv/bin/python" ]; then
    # --system-site-packages: der EPD-Treiber holt sich gpiozero/spidev/lgpio
    # als Distributionspakete. Ohne diesen Schalter fehlen sie im venv und der
    # Anzeige-Start stirbt mit ModuleNotFoundError.
    sudo -u "${NROJB_USER}" python3 -m venv --system-site-packages "${NROJB_DIR}/venv"
fi
sudo -u "${NROJB_USER}" "${NROJB_DIR}/venv/bin/pip" install --upgrade pip wheel -q
# Zwei Gruende, die Pins aus requirements.txt hier nicht zu verwenden:
# RPi.GPIO baut gegen aktuelle Kernel nicht mehr (lgpio/gpiozero decken es ab),
# und auf Debian 13 ist Python 3.13 - Pillow 9.4.0 hat dafuer kein Wheel und
# laesst sich nicht uebersetzen. Also nach Namen installieren, nicht nach Pin.
grep -v '^RPi.GPIO' "${NROJB_DIR}/requirements.txt" \
    | sed -E 's/[<>=!~].*$//' | grep -v '^$' > /tmp/nrojb-req.txt
echo "  Pakete: $(tr '\n' ' ' < /tmp/nrojb-req.txt)"
sudo -u "${NROJB_USER}" "${NROJB_DIR}/venv/bin/pip" install -q -r /tmp/nrojb-req.txt

log "8/9 Konfiguration"
CFG="${NROJB_DIR}/config/shared_config.json"
if [ -f "$CFG" ]; then
    python3 - "$CFG" "$EPD" "$PW_FILE" <<'PY'
import json, secrets, sys
cfg_path, epd, pw_path = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.load(open(cfg_path))
cfg["epd_type"] = epd
cfg.setdefault("web_auth_enabled", True)
cfg.setdefault("web_auth_user", "nrojb")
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
    chown "${NROJB_USER}:${NROJB_USER}" "$CFG"
    [ -f "$PW_FILE" ] && chmod 600 "$PW_FILE" && chown "${NROJB_USER}:${NROJB_USER}" "$PW_FILE"
else
    echo "  WARNUNG: ${CFG} fehlt - startet nrojb einmal, dann erneut ausfuehren."
fi

log "9/9 Dienst"
# Der Dienst schreibt seinen Ausgang in das Datenverzeichnis, nicht ins
# Systemlog. Auf DietPi liegt /var/log im RAM; dort waere der Ausgang nach
# dem Neustart weg. journalctl -u nrojb funktioniert zusaetzlich weiter.
install -d -o "${NROJB_USER}" -g "${NROJB_USER}" "${NROJB_DIR}/data/logs"
cat > /etc/systemd/system/nrojb.service <<UNIT
[Unit]
Description=nrojb E-Ink Display Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${NROJB_USER}
Group=${NROJB_USER}
WorkingDirectory=${NROJB_DIR}
# Jeder Dienststart zieht den naechsten zufaelligen Block aus den Listen.
# Das Minus davor: fehlen die Listen, startet nrojb trotzdem.
ExecStartPre=-${NROJB_DIR}/tools/next-batch.sh
ExecStart=${NROJB_DIR}/venv/bin/python ${NROJB_DIR}/nrojb.py
Restart=on-failure
RestartSec=10
Environment="PYTHONUNBUFFERED=1"
# iwgetid liegt in /usr/sbin; ohne diesen Pfad meldet die Anzeige kein WLAN.
Environment="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
StandardOutput=append:${NROJB_DIR}/data/logs/service.log
StandardError=append:${NROJB_DIR}/data/logs/service.log

[Install]
WantedBy=multi-user.target
UNIT

# Ohne Deckel waechst die Datei unbegrenzt. 5 MB x 2 wie bei den Modullogs.
cat > /etc/logrotate.d/nrojb <<ROTATE
${NROJB_DIR}/data/logs/service.log {
    su ${NROJB_USER} ${NROJB_USER}
    size 5M
    rotate 2
    missingok
    notifempty
    copytruncate
}
ROTATE
systemctl daemon-reload
systemctl enable nrojb.service
systemctl restart nrojb.service
sleep 8
systemctl --no-pager --lines=15 status nrojb.service || true

cat <<SUMMARY

Fertig.
  Quelltext : ${NROJB_DIR}  (${BRANCH})
  Panel     : ${EPD}
  Web-Login : nrojb / $(cat ${PW_FILE} 2>/dev/null || echo '(kein Passwort gesetzt)')
  Oberflaeche: http://$(hostname -I | awk '{print $1}'):8000

Wireless-Passwort im Web-UI nur setzen, wenn du es brauchst -
jede Anmeldung ist Pflicht, auch aus dem eigenen Netz.
SUMMARY
