"""shared/config.py — Konfigurasi zona terpisah RansomGuard.

Prinsip keamanan: kode sistem, berkas data/upload pengguna, backup vault,
dan state/kunci kriptografi TIDAK BOLEH berada dalam satu folder yang sama.

Empat zona independen:
1. APP_DIR    : kode program (agent/, dashboard/, shared/, simulator/)
2. DATA_DIR   : folder yang dipantau (dokumen dummy, canary, uploads/)
3. BACKUP_DIR : vault cadangan read-only (TERPISAH dari DATA_DIR)
4. STATE_DIR  : status, manifest SHA-256/HMAC, metadata upload, users, audit log
5. SECRET_DIR : kunci HMAC-SHA256 (0600) & Flask session secret (0600)

Mode otomatis:
- Di server Linux (root / unit systemd dengan /var/lib/ransomguard):
  /srv/ransomguard/files, /var/backups/ransomguard,
  /var/lib/ransomguard/state, /etc/ransomguard
- Di WSL / user biasa (tanpa sudo):
  ~/ransomguard-zones/{files,vault-backup,system-state,secrets}
- Semua path dapat di-override melalui environment variable.
"""
from __future__ import annotations

import os
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent


def _resolve_default_zones() -> tuple[Path, Path, Path, Path]:
    # Cek apakah deployment server Linux produksi sudah disiapkan / writable
    if os.name == "posix" and os.geteuid() == 0:
        return (
            Path("/srv/ransomguard/files"),
            Path("/var/backups/ransomguard"),
            Path("/var/lib/ransomguard/state"),
            Path("/etc/ransomguard"),
        )
    prod_root = Path("/var/lib/ransomguard")
    if prod_root.exists() and os.access(prod_root, os.W_OK):
        return (
            Path("/srv/ransomguard/files"),
            Path("/var/backups/ransomguard"),
            prod_root / "state",
            Path("/etc/ransomguard") if os.access("/etc/ransomguard", os.W_OK) else prod_root / "secrets",
        )
    # User-space terpisah (di luar folder kode proyek APP_DIR)
    home_base = Path.home() / "ransomguard-zones"
    return (
        home_base / "files",
        home_base / "vault-backup",
        home_base / "system-state",
        home_base / "secrets",
    )


_def_data, _def_backup, _def_state, _def_secret = _resolve_default_zones()


def _env_path(key: str, default: Path) -> Path:
    val = os.environ.get(key, "").strip()
    return Path(val).expanduser().resolve() if val else default.resolve()


DATA_DIR = _env_path("RANSOMGUARD_DATA_DIR", _def_data)
UPLOAD_DIR = _env_path("RANSOMGUARD_UPLOAD_DIR", DATA_DIR / "uploads")
BACKUP_DIR = _env_path("RANSOMGUARD_BACKUP_DIR", _def_backup)
STATE_DIR = _env_path("RANSOMGUARD_STATE_DIR", _def_state)
SECRET_DIR = _env_path("RANSOMGUARD_SECRET_DIR", _def_secret)

STATE_FILE = STATE_DIR / "state.json"
LOCK_FILE = STATE_DIR / "state.lock"
DB_FILE = STATE_DIR / "ransomguard.db"
MANIFEST_FILE = STATE_DIR / "manifest.json"
HASH_FILE = STATE_DIR / "hashes.json"
USERS_FILE = STATE_DIR / "users.json"
AUDIT_LOG_FILE = STATE_DIR / "audit_chain.jsonl"
NONCE_FILE = STATE_DIR / "nonces.json"

HMAC_KEY_FILE = SECRET_DIR / "hmac.key"
FLASK_KEY_FILE = SECRET_DIR / "flask.key"
INITIAL_ADMIN_FILE = SECRET_DIR / "initial_admin.txt"

RANSOM_NOTE = "README_RANSOM.txt"
MAX_UPLOAD_MB = int(os.environ.get("RANSOMGUARD_MAX_UPLOAD_MB", "50"))
MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
SIGNATURE_TTL_SECONDS = int(os.environ.get("RANSOMGUARD_SIG_TTL", "120"))
POLLER_SERVER_URL = os.environ.get("RANSOMGUARD_SERVER_URL", "http://127.0.0.1:5000").rstrip("/")
POLLER_INTERVAL_SECONDS = float(os.environ.get("RANSOMGUARD_POLLER_INTERVAL", "2.0"))

# Pesan file jebakan (canary) — wajib tetap di dalam DATA_DIR dan tidak pernah
# disentuh aktivitas normal. Begitu tersentuh, agen langsung memutus proses pelaku.
CANARY_CONTENT = (
    "FUCK YOU\n"
    "====================================================\n"
    "FILE JEBAKAN (CANARY HONEYPOT) — RANSOMGUARD ACTIVE.\n"
    "Anda baru saja menyentuh berkas jebakan sistem.\n"
    "Aktivitas Anda telah dicatat dengan tanda tangan\n"
    "SHA-256 + HMAC-SHA256, PID sedang dihentikan, dan\n"
    "berkas aman di vault backup terpisah.\n"
    "FUCK YOU.\n"
)


def _assert_isolated(child: Path, forbidden: Path, label: str) -> None:
    c = child.resolve()
    f = forbidden.resolve()
    if c == f or f in c.parents or c in f.parents:
        raise RuntimeError(
            f"KONFIGURASI TIDAK AMAN: {label} ({c}) tidak boleh berada di dalam/tumpang tindih dengan {f}."
        )


def validate_isolation() -> None:
    """Pastikan BACKUP_DIR, DATA_DIR, STATE_DIR, dan APP_DIR benar-benar terpisah."""
    _assert_isolated(BACKUP_DIR, DATA_DIR, "BACKUP_DIR vs DATA_DIR")
    _assert_isolated(STATE_DIR, DATA_DIR, "STATE_DIR vs DATA_DIR")
    _assert_isolated(SECRET_DIR, DATA_DIR, "SECRET_DIR vs DATA_DIR")
    _assert_isolated(BACKUP_DIR, APP_DIR, "BACKUP_DIR vs APP_DIR")
    _assert_isolated(DATA_DIR, APP_DIR, "DATA_DIR vs APP_DIR")


def ensure_zones() -> None:
    """Buat seluruh direktori zona dengan izin ketat."""
    validate_isolation()
    for d in (DATA_DIR, UPLOAD_DIR, BACKUP_DIR, STATE_DIR, SECRET_DIR):
        d.mkdir(parents=True, exist_ok=True)
    # Perketat izin pada direktori rahasia dan state di POSIX
    if os.name == "posix":
        for priv in (STATE_DIR, SECRET_DIR):
            try:
                priv.chmod(0o700)
            except OSError:
                pass
        for pub in (DATA_DIR, UPLOAD_DIR, BACKUP_DIR):
            try:
                pub.chmod(0o750)
            except OSError:
                pass


def describe_zones() -> dict[str, str]:
    return {
        "app_dir": str(APP_DIR),
        "data_dir": str(DATA_DIR),
        "upload_dir": str(UPLOAD_DIR),
        "backup_dir": str(BACKUP_DIR),
        "state_dir": str(STATE_DIR),
        "secret_dir": str(SECRET_DIR),
    }
