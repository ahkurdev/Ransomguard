"""shared/db.py — Layer database SQLite RansomGuard (di STATE_DIR terpisah).

Disimpan di `STATE_DIR/ransomguard.db` (izin 0600, mode WAL, thread-safe,
antar-proses aman dengan `busy_timeout=5000`).

Tabel:
- `users`        : akun admin/operator (password hash scrypt/pbkdf2)
- `files`        : manifest seluruh file terlindungi (dummy, canary, upload)
                   beserta SHA-256, file_hmac, dan record_hmac
- `audit_logs`   : rantai audit berantai (`prev_hash` + `entry_sha256` + `entry_hmac`)
- `system_state` : status runtime bersama (AMAN / SERANGAN / TERPULIHKAN, poller, dll.)
- `nonces`       : cache nonce anti-replay untuk API HMAC-SHA256
- `meta`         : tanda tangan `manifest_hmac`, fingerprint kunci, versi skema
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from shared import config

SCHEMA_VERSION = 1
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
    created_at    TEXT NOT NULL,
    updated_at    TEXT
);

CREATE TABLE IF NOT EXISTS files (
    rel_path      TEXT PRIMARY KEY,
    file_id       TEXT NOT NULL DEFAULT '',
    original_name TEXT NOT NULL,
    size          INTEGER NOT NULL,
    mime_type     TEXT NOT NULL DEFAULT 'application/octet-stream',
    kind          TEXT NOT NULL DEFAULT 'dummy',
    sha256        TEXT NOT NULL,
    file_hmac     TEXT NOT NULL,
    record_hmac   TEXT NOT NULL,
    uploaded_by   TEXT NOT NULL DEFAULT 'system',
    uploaded_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_kind ON files(kind);
CREATE INDEX IF NOT EXISTS idx_files_file_id ON files(file_id);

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


def init_db() -> Path:
    """Inisialisasi skema SQLite di STATE_DIR/ransomguard.db dengan izin 0600."""
    global _initialized_path
    config.ensure_zones()
    db_path = config.DB_FILE
    with _init_lock:
        if _initialized_path == db_path and db_path.exists():
            return db_path
        conn = _open_conn(db_path)
        try:
            conn.executescript(SCHEMA_SQL)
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
    """Context manager koneksi SQLite dengan transaksi eksplisit."""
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


def db_stats() -> dict[str, Any]:
    """Ringkasan ukuran & jumlah baris SQLite untuk dashboard & audit."""
    db_path = init_db()
    size = db_path.stat().st_size if db_path.exists() else 0
    with connect() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        files = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        uploads = conn.execute("SELECT COUNT(*) FROM files WHERE kind = 'upload'").fetchone()[0]
        canaries = conn.execute("SELECT COUNT(*) FROM files WHERE kind = 'canary'").fetchone()[0]
        audits = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        nonces = conn.execute("SELECT COUNT(*) FROM nonces").fetchone()[0]
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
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
    }
