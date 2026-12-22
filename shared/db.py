"""shared/db.py — Dual-Mode Database Layer (SQLite WAL ↔ PostgreSQL).

Mode dipilih otomatis berdasarkan environment variable `DATABASE_URL`:
- Kosong (default)                       -> SQLite WAL (`STATE_DIR/ransomguard.db`, 0600)
- `postgresql://user:pass@host:5432/db`  -> PostgreSQL (via `psycopg` v3)

Wrapper `DBConnection` menerjemahkan placeholder `?` -> `%s` dan menyatukan
helper SQL agar seluruh modul RansomGuard berjalan identik di kedua engine.
"""
from __future__ import annotations

import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from shared import config

SCHEMA_VERSION = 3
_init_lock = threading.Lock()
_initialized_target: str | None = None

SQLITE_SCHEMA = """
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

POSTGRES_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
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
    first_attempt DOUBLE PRECISION NOT NULL DEFAULT 0,
    locked_until  DOUBLE PRECISION NOT NULL DEFAULT 0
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
    data_percent      DOUBLE PRECISION,
    backup_percent    DOUBLE PRECISION,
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
    size             BIGINT NOT NULL,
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
    id            BIGSERIAL PRIMARY KEY,
    file_id       TEXT NOT NULL,
    rel_path      TEXT NOT NULL,
    original_name TEXT NOT NULL,
    folder        TEXT NOT NULL DEFAULT 'Umum',
    version       INTEGER NOT NULL,
    size          BIGINT NOT NULL,
    sha256        TEXT NOT NULL,
    file_hmac     TEXT NOT NULL,
    uploaded_by   TEXT NOT NULL,
    uploaded_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fv_name ON file_versions(original_name, folder);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq          BIGINT PRIMARY KEY,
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
    ts    BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nonces_ts ON nonces(ts);
"""

_SQLITE_MIGRATIONS = [
    ("users", "totp_secret", "ALTER TABLE users ADD COLUMN totp_secret TEXT"),
    ("users", "totp_enabled", "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0"),
    ("files", "folder", "ALTER TABLE files ADD COLUMN folder TEXT NOT NULL DEFAULT 'Umum'"),
    ("files", "version", "ALTER TABLE files ADD COLUMN version INTEGER NOT NULL DEFAULT 1"),
    ("files", "is_risky", "ALTER TABLE files ADD COLUMN is_risky INTEGER NOT NULL DEFAULT 0"),
    ("files", "encrypted_backup", "ALTER TABLE files ADD COLUMN encrypted_backup INTEGER NOT NULL DEFAULT 0"),
]


class DBConnection:
    """Wrapper tipis untuk menyatukan API SQLite & PostgreSQL."""

    def __init__(self, raw: Any, engine: str):
        self._raw = raw
        self.engine = engine

    def _adapt_sql(self, sql: str) -> str:
        if self.engine == "postgres":
            s = sql.strip()
            # Abaikan perintah transaksi manual autocommit SQLite bila di psycopg
            if s.upper().startswith("INSERT OR IGNORE INTO "):
                s = "INSERT INTO " + s[len("INSERT OR IGNORE INTO ") :]
                if not s.rstrip(";").upper().endswith("DO NOTHING"):
                    s = s.rstrip(";") + " ON CONFLICT DO NOTHING"
            elif s.upper().startswith("INSERT OR REPLACE INTO meta"):
                s = (
                    "INSERT INTO meta(key, value) VALUES (%s, %s) "
                    "ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value"
                )
            return s.replace("?", "%s")
        return sql

    def execute(self, sql: str, params: tuple | list = ()) -> Any:
        upper = sql.strip().upper()
        if self.engine == "postgres":
            if upper in ("BEGIN IMMEDIATE;", "BEGIN IMMEDIATE"):
                return self._raw.execute("BEGIN")
            if upper in ("COMMIT;", "COMMIT"):
                return self._raw.commit()
            if upper in ("ROLLBACK;", "ROLLBACK"):
                return self._raw.rollback()
            adapted = self._adapt_sql(sql)
            return self._raw.execute(adapted, tuple(params)) if params else self._raw.execute(adapted)
        return self._raw.execute(sql, tuple(params)) if params else self._raw.execute(sql)

    def executescript(self, script: str) -> None:
        if self.engine == "postgres":
            for stmt in script.split(";"):
                s = stmt.strip()
                if s:
                    self._raw.execute(s)
        else:
            self._raw.executescript(script)

    def close(self) -> None:
        self._raw.close()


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


def _open_raw_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _open_raw_postgres() -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "DATABASE_URL PostgreSQL diset, tetapi paket `psycopg` belum terpasang. "
            "Jalankan: pip install 'psycopg[binary]>=3.1'"
        ) from exc
    return psycopg.connect(config.DATABASE_URL, autocommit=True, row_factory=dict_row, connect_timeout=10)


def engine_name() -> str:
    return "postgres" if config.is_postgres() else "sqlite"


def _seed_defaults(conn: DBConnection) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for folder in ("Umum", "Dokumen", "Gambar", "Arsip"):
        conn.execute(
            "INSERT OR IGNORE INTO folders(name, created_at, created_by) VALUES (?, ?, 'system')",
            (folder, now),
        )
    conn.execute(
        "INSERT INTO meta(key, value) VALUES ('schema_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(SCHEMA_VERSION),),
    )


def init_db() -> str:
    global _initialized_target
    config.ensure_zones()
    eng = engine_name()
    target = config.DATABASE_URL if eng == "postgres" else str(config.DB_FILE)
    with _init_lock:
        if _initialized_target == target and (eng == "postgres" or config.DB_FILE.exists()):
            return target
        if eng == "postgres":
            conn = DBConnection(_open_raw_postgres(), "postgres")
            try:
                conn.executescript(POSTGRES_SCHEMA)
                _seed_defaults(conn)
            finally:
                conn.close()
        else:
            raw = _open_raw_sqlite(config.DB_FILE)
            conn = DBConnection(raw, "sqlite")
            try:
                conn.executescript(SQLITE_SCHEMA)
                for table, col, sql in _SQLITE_MIGRATIONS:
                    cols = {row["name"] for row in raw.execute(f"PRAGMA table_info({table})").fetchall()}
                    if col not in cols:
                        raw.execute(sql)
                _seed_defaults(conn)
            finally:
                conn.close()
            _secure_db_files(config.DB_FILE)
        _initialized_target = target
    return target


@contextmanager
def connect() -> Iterator[DBConnection]:
    init_db()
    eng = engine_name()
    if eng == "postgres":
        conn = DBConnection(_open_raw_postgres(), "postgres")
        try:
            yield conn
        finally:
            conn.close()
    else:
        conn = DBConnection(_open_raw_sqlite(config.DB_FILE), "sqlite")
        try:
            yield conn
        finally:
            conn.close()
            _secure_db_files(config.DB_FILE)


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


def ping() -> tuple[bool, str]:
    try:
        with connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return True, "OK"
    except Exception as exc:
        return False, str(exc)


def snapshot_db(keep_last: int = 10) -> Path:
    """Snapshot konsisten database ke `BACKUP_DIR/_db_snapshots/` (read-only)."""
    init_db()
    config.DB_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")

    if config.is_postgres():
        import json

        dst = config.DB_BACKUP_DIR / f"ransomguard-pg-{ts}.json"
        dump: dict[str, list[dict]] = {}
        with connect() as conn:
            for tbl in ("meta", "users", "folders", "files", "file_versions", "nodes", "audit_logs", "system_state"):
                rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
                dump[tbl] = [dict(r) for r in rows]
        dst.write_text(json.dumps(dump, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    else:
        dst = config.DB_BACKUP_DIR / f"ransomguard-{ts}.db"
        with connect() as src_conn:
            dst_conn = sqlite3.connect(str(dst))
            try:
                src_conn._raw.backup(dst_conn)
            finally:
                dst_conn.close()
    try:
        dst.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass

    snaps = sorted(config.DB_BACKUP_DIR.glob("ransomguard-*"))
    for old in snaps[:-keep_last]:
        try:
            old.chmod(old.stat().st_mode | stat.S_IWRITE)
            old.unlink()
        except OSError:
            pass
    return dst


def db_stats() -> dict[str, Any]:
    init_db()
    is_pg = config.is_postgres()
    with connect() as conn:
        def _cnt(sql: str) -> int:
            r = conn.execute(sql).fetchone()
            return int(list(r.values())[0] if isinstance(r, dict) else r[0])

        users = _cnt("SELECT COUNT(*) FROM users")
        files = _cnt("SELECT COUNT(*) FROM files")
        uploads = _cnt("SELECT COUNT(*) FROM files WHERE kind = 'upload'")
        canaries = _cnt("SELECT COUNT(*) FROM files WHERE kind = 'canary'")
        audits = _cnt("SELECT COUNT(*) FROM audit_logs")
        nonces = _cnt("SELECT COUNT(*) FROM nonces")
        nodes = _cnt("SELECT COUNT(*) FROM nodes")
        sessions_active = _cnt("SELECT COUNT(*) FROM sessions WHERE revoked = 0")
        folders = _cnt("SELECT COUNT(*) FROM folders")
        if is_pg:
            sz_r = conn.execute("SELECT pg_database_size(current_database())").fetchone()
            size = int(list(sz_r.values())[0] if isinstance(sz_r, dict) else sz_r[0])
            mode = "MVCC"
            path_disp = "PostgreSQL (DATABASE_URL)"
        else:
            mode_r = conn.execute("PRAGMA journal_mode;").fetchone()
            mode = str(mode_r[0]).upper()
            size = config.DB_FILE.stat().st_size if config.DB_FILE.exists() else 0
            path_disp = str(config.DB_FILE)

    snaps = list(config.DB_BACKUP_DIR.glob("ransomguard-*")) if config.DB_BACKUP_DIR.exists() else []
    return {
        "engine": "PostgreSQL" if is_pg else "SQLite",
        "path": path_disp,
        "size_bytes": size,
        "journal_mode": mode,
        "schema_version": SCHEMA_VERSION,
        "users": users,
        "files": files,
        "uploads": uploads,
        "canaries": canaries,
        "audit_logs": audits,
        "nonces": nonces,
        "nodes": nodes,
        "sessions_active": sessions_active,
        "folders": folders,
        "snapshots": len(snaps),
    }
