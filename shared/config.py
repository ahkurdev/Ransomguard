"""shared/config.py — Konfigurasi Enterprise 4-Zona RansomGuard.

Mendukung deployment lokal/WSL, systemd Linux, maupun Docker Compose produksi.
"""
from __future__ import annotations

import os
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent


def _resolve_default_zones() -> tuple[Path, Path, Path, Path]:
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
DB_BACKUP_DIR = BACKUP_DIR / "_db_snapshots"
STATE_DIR = _env_path("RANSOMGUARD_STATE_DIR", _def_state)
SECRET_DIR = _env_path("RANSOMGUARD_SECRET_DIR", _def_secret)

STATE_FILE = STATE_DIR / "state.json"
LOCK_FILE = STATE_DIR / "state.lock"
DB_FILE = STATE_DIR / "ransomguard.db"
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
MANIFEST_FILE = STATE_DIR / "manifest.json"
HASH_FILE = STATE_DIR / "hashes.json"
USERS_FILE = STATE_DIR / "users.json"
AUDIT_LOG_FILE = STATE_DIR / "audit_chain.jsonl"
NONCE_FILE = STATE_DIR / "nonces.json"

HMAC_KEY_FILE = SECRET_DIR / "hmac.key"
BACKUP_KEY_FILE = SECRET_DIR / "backup.key"
FLASK_KEY_FILE = SECRET_DIR / "flask.key"
INITIAL_ADMIN_FILE = SECRET_DIR / "initial_admin.txt"

RANSOM_NOTE = "README_RANSOM.txt"
MAX_UPLOAD_MB = int(os.environ.get("RANSOMGUARD_MAX_UPLOAD_MB", "50"))
MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
MAX_TOTAL_STORAGE_MB = int(os.environ.get("RANSOMGUARD_MAX_TOTAL_MB", "2048"))
SIGNATURE_TTL_SECONDS = int(os.environ.get("RANSOMGUARD_SIG_TTL", "120"))
POLLER_SERVER_URL = os.environ.get("RANSOMGUARD_SERVER_URL", "http://127.0.0.1:5000").rstrip("/")
POLLER_INTERVAL_SECONDS = float(os.environ.get("RANSOMGUARD_POLLER_INTERVAL", "2.0"))
ENCRYPT_BACKUP = os.environ.get("RANSOMGUARD_ENCRYPT_BACKUP", "1").strip() != "0"

# ClamAV opsional (aktifkan via env saat container clamav berjalan)
CLAMAV_HOST = os.environ.get("RANSOMGUARD_CLAMAV_HOST", "").strip()
CLAMAV_PORT = int(os.environ.get("RANSOMGUARD_CLAMAV_PORT", "3310"))
CLAMAV_TIMEOUT = float(os.environ.get("RANSOMGUARD_CLAMAV_TIMEOUT", "15"))

# Rate limit HTTP per IP (sliding window)
RATE_LIMIT_LOGIN_PER_MIN = int(os.environ.get("RANSOMGUARD_RL_LOGIN", "20"))
RATE_LIMIT_UPLOAD_PER_MIN = int(os.environ.get("RANSOMGUARD_RL_UPLOAD", "30"))
RATE_LIMIT_API_PER_MIN = int(os.environ.get("RANSOMGUARD_RL_API", "300"))
LOG_JSON = os.environ.get("RANSOMGUARD_LOG_JSON", "0").strip() == "1"

# Token download sementara (detik)
SIGNED_URL_TTL_SECONDS = int(os.environ.get("RANSOMGUARD_DOWNLOAD_TTL", "300"))

RISKY_EXTENSIONS = frozenset(
    {
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
        ".sh", ".bash", ".zsh", ".php", ".py", ".pl", ".rb", ".jar", ".msi",
        ".scr", ".com", ".pif", ".hta", ".so", ".elf", ".apk", ".dmg",
    }
)

_DEFAULT_CANARY = (
    "RANSOMGUARD SECURITY HONEYPOT — ACCESS DENIED\n"
    "====================================================\n"
    "This is a monitored canary decoy file.\n"
    "Unauthorized modification, encryption, or deletion\n"
    "has been recorded with SHA-256 + HMAC-SHA256 evidence.\n"
    "Active defense response and encrypted vault recovery\n"
    "have been triggered.\n"
)
CANARY_CONTENT = os.environ.get("RANSOMGUARD_CANARY_TEXT", _DEFAULT_CANARY)


def is_postgres() -> bool:
    return DATABASE_URL.lower().startswith(("postgres://", "postgresql://"))


def _assert_isolated(child: Path, forbidden: Path, label: str) -> None:
    c = child.resolve()
    f = forbidden.resolve()
    if c == f or f in c.parents or c in f.parents:
        raise RuntimeError(
            f"KONFIGURASI TIDAK AMAN: {label} ({c}) tidak boleh berada di dalam/tumpang tindih dengan {f}."
        )


def validate_isolation() -> None:
    _assert_isolated(BACKUP_DIR, DATA_DIR, "BACKUP_DIR vs DATA_DIR")
    _assert_isolated(STATE_DIR, DATA_DIR, "STATE_DIR vs DATA_DIR")
    _assert_isolated(SECRET_DIR, DATA_DIR, "SECRET_DIR vs DATA_DIR")
    _assert_isolated(BACKUP_DIR, APP_DIR, "BACKUP_DIR vs APP_DIR")
    _assert_isolated(DATA_DIR, APP_DIR, "DATA_DIR vs APP_DIR")


def ensure_zones() -> None:
    validate_isolation()
    for d in (DATA_DIR, UPLOAD_DIR, BACKUP_DIR, DB_BACKUP_DIR, STATE_DIR, SECRET_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        for priv in (STATE_DIR, SECRET_DIR):
            try:
                priv.chmod(0o700)
            except OSError:
                pass
        for pub in (DATA_DIR, UPLOAD_DIR, BACKUP_DIR, DB_BACKUP_DIR):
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
        "db_backup_dir": str(DB_BACKUP_DIR),
        "state_dir": str(STATE_DIR),
        "secret_dir": str(SECRET_DIR),
        "db_engine": "PostgreSQL" if is_postgres() else "SQLite",
    }
