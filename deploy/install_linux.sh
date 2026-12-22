#!/usr/bin/env bash
# deploy/install_linux.sh — Installer RansomGuard + Poller untuk Server Linux (systemd)
#
# Memisahkan 4 zona secara ketat:
#   /opt/ransomguard           -> Kode aplikasi (sistem)
#   /srv/ransomguard/files     -> Berkas data/upload & file jebakan canary
#   /var/backups/ransomguard   -> Vault backup read-only (0444), TERPISAH
#   /var/lib/ransomguard/state -> State, manifest HMAC-SHA256, users, audit chain
#   /etc/ransomguard           -> Kunci HMAC 256-bit (0600) & config env
#
# Jalankan sebagai root:
#   sudo bash deploy/install_linux.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: Jalankan sebagai root (sudo bash deploy/install_linux.sh)." >&2
    exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="/opt/ransomguard"
DATA_DIR="/srv/ransomguard/files"
BACKUP_DIR="/var/backups/ransomguard"
STATE_DIR="/var/lib/ransomguard/state"
SECRET_DIR="/etc/ransomguard"
USER="ransomguard"

echo "[1/5] Membuat user sistem '$USER' & struktur zona terpisah..."
id -u "$USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USER"

mkdir -p "$APP_DIR" "$DATA_DIR/uploads" "$BACKUP_DIR" "$STATE_DIR" "$SECRET_DIR"
chown -R "$USER:$USER" "$DATA_DIR" "$BACKUP_DIR" "$STATE_DIR" "$SECRET_DIR"
chmod 750 "$DATA_DIR" "$DATA_DIR/uploads" "$BACKUP_DIR"
chmod 700 "$STATE_DIR" "$SECRET_DIR"

echo "[2/5] Menyalin kode aplikasi ke $APP_DIR (terpisah dari data & backup)..."
rsync -a --delete \
    --exclude=.venv/ \
    --exclude=target/ \
    --exclude=__pycache__/ \
    --exclude=*.pyc \
    "$SRC_DIR/" "$APP_DIR/"
chown -R root:"$USER" "$APP_DIR"
chmod -R g+rX "$APP_DIR"

echo "[3/5] Menyiapkan Python virtual environment..."
if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
    python3 -m venv "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "[4/5] Menulis konfigurasi /etc/ransomguard/ransomguard.env & inisialisasi zona..."
if [ ! -f "$SECRET_DIR/ransomguard.env" ]; then
    cp "$APP_DIR/deploy/ransomguard.env.example" "$SECRET_DIR/ransomguard.env"
    chown "$USER:$USER" "$SECRET_DIR/ransomguard.env"
    chmod 600 "$SECRET_DIR/ransomguard.env"
fi

su -s /bin/bash "$USER" -c "set -a; source '$SECRET_DIR/ransomguard.env'; set +a; '$APP_DIR/.venv/bin/python' '$APP_DIR/setup_target.py'"

echo "[5/5] Memasang & mengaktifkan unit systemd (dashboard, watcher, poller)..."
cp "$APP_DIR/deploy/ransomguard-dashboard.service" /etc/systemd/system/
cp "$APP_DIR/deploy/ransomguard-watcher.service" /etc/systemd/system/
cp "$APP_DIR/deploy/ransomguard-poller.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ransomguard-dashboard.service ransomguard-watcher.service ransomguard-poller.service

echo ""
echo "=== Instalasi Server Linux Selesai ==="
systemctl --no-pager --plain status ransomguard-dashboard.service ransomguard-watcher.service ransomguard-poller.service | head -n 30 || true
echo ""
echo "Kredensial awal admin:"
cat "$SECRET_DIR/initial_admin.txt" 2>/dev/null || echo "  (sudah ada di $STATE_DIR/users.json)"
echo ""
echo "Ubah password admin:"
echo "  sudo -u $USER env \$(cat $SECRET_DIR/ransomguard.env | grep -v '^#' | xargs) $APP_DIR/.venv/bin/python -m shared.auth set-password admin 'PasswordBaruKuat!'"
