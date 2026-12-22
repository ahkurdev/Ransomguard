"""shared/state.py — Status runtime bersama RansomGuard berbasis SQLite.

Seluruh status (`system_state`) dan log kejadian (`audit_logs` berantai
SHA-256 + HMAC-SHA256) disimpan secara atomik di SQLite
(`STATE_DIR/ransomguard.db`, mode WAL, izin 0600).
"""
from __future__ import annotations

import json
import threading
from datetime import datetime

from shared import config, db, security

BASE_DIR = config.APP_DIR
STATE_FILE = config.STATE_FILE
LOCK_FILE = config.LOCK_FILE

STATUS_AMAN = "AMAN"
STATUS_SERANGAN = "SERANGAN TERDETEKSI"
STATUS_TERPULIHKAN = "TERPULIHKAN"

_local_lock = threading.Lock()


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _default_state() -> dict:
    return {
        "status": STATUS_AMAN,
        "updated_at": _now(),
        "events": [],
        "mode": "auto",
        "command": None,
        "attack_started_at": None,
        "detected_at": None,
        "recovered_at": None,
        "killed_pid": None,
        "files_encrypted_before_kill": 0,
        "integrity_percent": None,
        "hmac_ok": True,
        "backup_integrity_percent": None,
        "manifest_valid": True,
        "audit_chain_valid": True,
        "poller_last_seen": None,
        "poller_mode": None,
        "poller_host": None,
    }


def _fetch_recent_events(limit: int = 200) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT seq, time, kind, message, file, pid, actor, entry_sha256, entry_hmac "
            "FROM audit_logs ORDER BY seq DESC LIMIT ?",
            (limit,),
        ).fetchall()
    rows.reverse()
    return [
        {
            "seq": int(r["seq"]),
            "time": r["time"],
            "kind": r["kind"],
            "message": r["message"],
            "file": r["file"],
            "pid": r["pid"],
            "actor": r["actor"],
            "entry_sha256": r["entry_sha256"],
            "entry_hmac": r["entry_hmac"],
        }
        for r in rows
    ]


def read_state() -> dict:
    with _local_lock, db.connect() as conn:
        rows = conn.execute("SELECT key, value FROM system_state").fetchall()
    merged = _default_state()
    for row in rows:
        k = row["key"]
        if k == "events":
            continue
        try:
            merged[k] = json.loads(row["value"])
        except (json.JSONDecodeError, TypeError):
            merged[k] = row["value"]
    merged["events"] = _fetch_recent_events(200)
    return merged


def write_state(state: dict) -> None:
    state_copy = dict(state)
    state_copy.pop("events", None)
    state_copy["updated_at"] = _now()
    with _local_lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            for k, v in state_copy.items():
                conn.execute(
                    "INSERT INTO system_state(key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, json.dumps(v, ensure_ascii=False)),
                )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def reset_state() -> dict:
    state = _default_state()
    write_state(state)
    return state


def set_status(status: str, **extra) -> dict:
    state = read_state()
    state["status"] = status
    state.update(extra)
    write_state(state)
    return state


def set_command(command: str | None) -> dict:
    state = read_state()
    state["command"] = command
    write_state(state)
    return state


def consume_command() -> str | None:
    with _local_lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT value FROM system_state WHERE key = 'command'").fetchone()
            cmd = json.loads(row["value"]) if row else None
            if cmd:
                conn.execute(
                    "INSERT INTO system_state(key, value) VALUES ('command', 'null') "
                    "ON CONFLICT(key) DO UPDATE SET value = 'null'"
                )
            conn.execute("COMMIT;")
            return cmd
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def add_event(
    kind: str,
    message: str,
    filename: str | None = None,
    pid: int | None = None,
    actor: str = "system",
) -> dict:
    security.append_audit(kind, message, filename=filename, pid=pid, actor=actor)
    return read_state()
