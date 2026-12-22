"""shared/db.py — Database SQLite WAL RansomGuard (Schema v2).

Tabel:
- `meta`           : tanda tangan `manifest_hmac`, versi skema, key fingerprint
- `users`          : akun operator/admin (scrypt hash, RBAC role, TOTP 2FA opsional)
- `login_attempts` : lockout brute-force persisten lintas restart
- `sessions`       : pelacakan sesi aktif & revocation
- `nodes`          : registry multi-node Linux Server Poller
- `folders`        : folder/kategori virtual brankas upload
- `files`          : manifest seluruh berkas terlindungi (SHA-256 + HMAC-SHA256)
- `file_versions`  : riwayat versi berkas upload
- `audit_logs`     : rantai audit tamper-evident (`prev_hash` + SHA-256 + HMAC-SHA256)
- `system_state`   : status runtime bersama
- `nonces`         : cache nonce anti-replay API HMAC-SHA256
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from shared import config

SCHEMA_VERSION = 2
_init_lock = threading.Lock()
_initialized_path: Path | None = None

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin',
    totp_secret   TEXT,
    totp_enabled  INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key   TEXT PRIMARY KEY,
    failures      INTEGER NOT NULL DEFAULT 0,
    first_attempt REAL NOT NULL DEFAULT 0,
    locked_until  REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    sid         TEXT PRIMARY KEY,
    username    TEXT NOT NULL,
    ip          TEXT,
    user_agent  TEXT,
    created_at  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);

CREATE TABLE IF NOT EXISTS nodes (
    node_id           TEXT PRIMARY KEY,
    hostname          TEXT NOT NULL,
    ip                TEXT,
    mode              TEXT NOT NULL DEFAULT 'polling',
    last_seen         TEXT NOT NULL,
    manifest_valid    INTEGER NOT NULL DEFAULT 1,
    audit_chain_valid INTEGER NOT NULL DEFAULT 1,
    data_percent      REAL,
    backup_percent    REAL,
    backup_encrypted  INTEGER NOT NULL DEFAULT 1,
    issue_count       INTEGER NOT NULL DEFAULT 0,
    key_fingerprint   TEXT
);

CREATE TABLE IF NOT EXISTS folders (
    name       TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS files (
    rel_path         TEXT PRIMARY KEY,
    file_id          TEXT NOT NULL DEFAULT '',
    original_name    TEXT NOT NULL,
    folder           TEXT NOT NULL DEFAULT 'Umum',
    size             INTEGER NOT NULL,
    mime_type        TEXT NOT NULL DEFAULT 'application/octet-stream',
    kind             TEXT NOT NULL DEFAULT 'dummy',
    version          INTEGER NOT NULL DEFAULT 1,
    is_risky         INTEGER NOT NULL DEFAULT 0,
    encrypted_backup INTEGER NOT NULL DEFAULT 0,
    sha256           TEXT NOT NULL,
    file_hmac        TEXT NOT NULL,
    record_hmac      TEXT NOT NULL,
    uploaded_by      TEXT NOT NULL DEFAULT 'system',
    uploaded_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_kind ON files(kind);
CREATE INDEX IF NOT EXISTS idx_files_file_id ON files(file_id);

CREATE TABLE IF NOT EXISTS file_versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id       TEXT NOT NULL,
    rel_path      TEXT NOT NULL,
    original_name TEXT NOT NULL,
    folder        TEXT NOT NULL DEFAULT 'Umum',
    version       INTEGER NOT NULL,
    size          INTEGER NOT NULL,
    sha256        TEXT NOT NULL,
    file_hmac     TEXT NOT NULL,
    uploaded_by   TEXT NOT NULL,
    uploaded_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fv_name ON file_versions(original_name, folder);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    time         TEXT NOT NULL,
    kind         TEXT NOT NULL,
    message      TEXT NOT NULL,
    file         TEXT,
    pid          INTEGER,
    actor        TEXT NOT NULL DEFAULT 'system',
    prev_hash    TEXT NOT NULL,
    entry_sha256 TEXT NOT NULL,
    entry_hmac   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    ts    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nonces_ts ON nonces(ts);
"""

_MIGRATIONS = [
    ("users", "totp_secret", "ALTER TABLE users ADD COLUMN totp_secret TEXT"),
    ("users", "totp_enabled", "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0"),
    ("files", "folder", "ALTER TABLE files ADD COLUMN folder TEXT NOT NULL DEFAULT 'Umum'"),
    ("files", "version", "ALTER TABLE files ADD COLUMN version INTEGER NOT NULL DEFAULT 1"),
    ("files", "is_risky", "ALTER TABLE files ADD COLUMN is_risky INTEGER NOT NULL DEFAULT 0"),
    ("files", "encrypted_backup", "ALTER TABLE files ADD COLUMN encrypted_backup INTEGER NOT NULL DEFAULT 0"),
]


def _secure_db_files(db_path: Path) -> None:
    if os.name != "posix":
        return
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            try:
                p.chmod(0o600)
            except OSError:
                pass


def _open_conn(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _run_migrations(conn: sqlite3.Connection) -> None:
    for table, col, sql in _MIGRATIONS:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            conn.execute(sql)
    # Pastikan folder bawaan selalu ada
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for default_folder in ("Umum", "Dokumen", "Gambar", "Arsip"):
        conn.execute(
            "INSERT OR IGNORE INTO folders(name, created_at, created_by) VALUES (?, ?, 'system')",
            (default_folder, now),
        )


def init_db() -> Path:
    global _initialized_path
    config.ensure_zones()
    db_path = config.DB_FILE
    with _init_lock:
        if _initialized_path == db_path and db_path.exists():
            return db_path
        conn = _open_conn(db_path)
        try:
            conn.executescript(SCHEMA_SQL)
            _run_migrations(conn)
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
        finally:
            conn.close()
        _secure_db_files(db_path)
        _initialized_path = db_path
    return db_path


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    db_path = init_db()
    conn = _open_conn(db_path)
    try:
        yield conn
    finally:
        conn.close()
        _secure_db_files(db_path)


def get_meta(key: str, default: str = "") -> str:
    with connect() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default


def set_meta(key: str, value: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )


def snapshot_db(keep_last: int = 10) -> Path:
    """Buat snapshot konsisten SQLite ke vault backup terpisah (`_db_snapshots/`), read-only."""
    src_path = init_db()
    config.DB_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    dst = config.DB_BACKUP_DIR / f"ransomguard-{ts}.db"

    with connect() as src_conn:
        dst_conn = sqlite3.connect(str(dst))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    try:
        dst.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass

    # Rotasi: simpan keep_last snapshot terbaru
    snaps = sorted(config.DB_BACKUP_DIR.glob("ransomguard-*.db"))
    for old in snaps[:-keep_last]:
        try:
            old.chmod(old.stat().st_mode | stat.S_IWRITE)
            old.unlink()
        except OSError:
            pass
    return dst


def db_stats() -> dict[str, Any]:
    db_path = init_db()
    size = db_path.stat().st_size if db_path.exists() else 0
    with connect() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        files = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        uploads = conn.execute("SELECT COUNT(*) FROM files WHERE kind = 'upload'").fetchone()[0]
        canaries = conn.execute("SELECT COUNT(*) FROM files WHERE kind = 'canary'").fetchone()[0]
        audits = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        nonces = conn.execute("SELECT COUNT(*) FROM nonces").fetchone()[0]
        nodes = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        sessions_active = conn.execute("SELECT COUNT(*) FROM sessions WHERE revoked = 0").fetchone()[0]
        folders = conn.execute("SELECT COUNT(*) FROM folders").fetchone()[0]
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    snaps = list(config.DB_BACKUP_DIR.glob("ransomguard-*.db")) if config.DB_BACKUP_DIR.exists() else []
    return {
        "engine": "SQLite",
        "path": str(db_path),
        "size_bytes": size,
        "journal_mode": str(mode).upper(),
        "schema_version": SCHEMA_VERSION,
        "users": int(users),
        "files": int(files),
        "uploads": int(uploads),
        "canaries": int(canaries),
        "audit_logs": int(audits),
        "nonces": int(nonces),
        "nodes": int(nodes),
        "sessions_active": int(sessions_active),
        "folders": int(folders),
        "snapshots": len(snaps),
    }
