"""shared/auth.py — Autentikasi, RBAC, persistent brute-force lockout, sesi & 2FA TOTP.

Semua data tersimpan di SQLite (`users`, `login_attempts`, `sessions`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import sys
import threading
import time
from datetime import datetime
from urllib.parse import quote

from werkzeug.security import check_password_hash, generate_password_hash

from shared import config, db, security

_lock = threading.Lock()
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
WINDOW_SECONDS = 300
VALID_ROLES = ("admin", "viewer")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _hash_password(password: str) -> str:
    try:
        return generate_password_hash(password, method="scrypt")
    except ValueError:
        return generate_password_hash(password, method="pbkdf2:sha256:600000")


# ---------------------------------------------------------------------------
# TOTP (RFC 6238) 2FA murni stdlib (tanpa dependensi tambahan)
# ---------------------------------------------------------------------------
def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_uri(username: str, secret: str, issuer: str = "RansomGuard") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    code_clean = (code or "").strip().replace(" ", "")
    if len(code_clean) != 6 or not code_clean.isdigit():
        return False
    step = int(time.time() // 30)
    for delta in range(-window, window + 1):
        if security.compare_digest_safe(_totp_at(secret, step + delta), code_clean):
            return True
    return False


# ---------------------------------------------------------------------------
# Manajemen User & RBAC
# ---------------------------------------------------------------------------
def list_users() -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, username, role, totp_enabled, created_at, updated_at FROM users ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "username": r["username"],
            "role": r["role"],
            "totp_enabled": bool(r["totp_enabled"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def get_user(username: str) -> dict | None:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role, totp_secret, totp_enabled, created_at, updated_at "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def ensure_default_admin() -> tuple[str, str | None]:
    with _lock:
        users = list_users()
        if users:
            return users[0]["username"], None

        username = os.environ.get("RANSOMGUARD_ADMIN_USER", "admin").strip() or "admin"
        env_pass = os.environ.get("RANSOMGUARD_ADMIN_PASS", "").strip()
        password = env_pass if env_pass else secrets.token_urlsafe(12)
        now = _now()

        with db.connect() as conn:
            conn.execute(
                "INSERT INTO users(username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)",
                (username, _hash_password(password), now),
            )

        note = (
            "RansomGuard Initial Admin Credentials\n"
            f"Username : {username}\n"
            f"Password : {password}\n"
            f"Ubah segera dengan: python -m shared.auth set-password {username} <PASSWORD_BARU>\n"
        )
        security._write_private_bytes(config.INITIAL_ADMIN_FILE, note.encode("utf-8"))
        security.append_audit("auth", f"Akun admin awal '{username}' dibuat", actor="system")
        return username, password


def create_user(username: str, password: str, role: str = "viewer", actor: str = "admin") -> None:
    uname = (username or "").strip()
    if len(uname) < 3 or len(uname) > 40 or not uname.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Username harus 3–40 karakter alfanumerik (boleh _ atau -).")
    if len(password) < 8:
        raise ValueError("Password minimal 8 karakter.")
    if role not in VALID_ROLES:
        raise ValueError("Role harus 'admin' atau 'viewer'.")
    if get_user(uname):
        raise ValueError(f"Username '{uname}' sudah terdaftar.")
    with _lock, db.connect() as conn:
        conn.execute(
            "INSERT INTO users(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (uname, _hash_password(password), role, _now()),
        )
    security.append_audit("auth", f"User baru '{uname}' (role={role}) dibuat", actor=actor)


def delete_user(username: str, actor: str = "admin") -> None:
    users = list_users()
    target = next((u for u in users if u["username"] == username), None)
    if not target:
        raise ValueError("User tidak ditemukan.")
    if target["role"] == "admin":
        admin_count = sum(1 for u in users if u["role"] == "admin")
        if admin_count <= 1:
            raise ValueError("Tidak dapat menghapus satu-satunya akun admin.")
    with _lock, db.connect() as conn:
        conn.execute("DELETE FROM users WHERE username = ?", (username,))
        conn.execute("UPDATE sessions SET revoked = 1 WHERE username = ?", (username,))
    security.append_audit("auth", f"User '{username}' dihapus & seluruh sesinya dicabut", actor=actor)


def set_password(username: str, password: str, role: str | None = None, actor: str | None = None) -> None:
    if len(password) < 8:
        raise ValueError("Password minimal 8 karakter.")
    now = _now()
    existing = get_user(username)
    final_role = role if role in VALID_ROLES else (existing["role"] if existing else "admin")
    pw_hash = _hash_password(password)
    with _lock, db.connect() as conn:
        conn.execute(
            """
            INSERT INTO users(username, password_hash, role, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                password_hash=excluded.password_hash,
                role=excluded.role,
                updated_at=excluded.updated_at
            """,
            (username, pw_hash, final_role, now, now),
        )
    if config.INITIAL_ADMIN_FILE.exists():
        try:
            config.INITIAL_ADMIN_FILE.unlink()
        except OSError:
            pass
    security.append_audit("auth", f"Password akun '{username}' diperbarui", actor=actor or username)


def setup_totp(username: str) -> tuple[str, str]:
    secret = generate_totp_secret()
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE username = ?",
            (secret, _now(), username),
        )
    return secret, totp_uri(username, secret)


def enable_totp(username: str, code: str) -> bool:
    u = get_user(username)
    if not u or not u.get("totp_secret"):
        return False
    if not verify_totp(u["totp_secret"], code):
        return False
    with db.connect() as conn:
        conn.execute("UPDATE users SET totp_enabled = 1, updated_at = ? WHERE username = ?", (_now(), username))
    security.append_audit("auth", f"2FA TOTP diaktifkan untuk '{username}'", actor=username)
    return True


def disable_totp(username: str) -> None:
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_enabled = 0, updated_at = ? WHERE username = ?",
            (_now(), username),
        )
    security.append_audit("auth", f"2FA TOTP dinonaktifkan untuk '{username}'", actor=username)


# ---------------------------------------------------------------------------
# Persistent Brute-Force Lockout (SQLite `login_attempts`)
# ---------------------------------------------------------------------------
def _attempt_key(username: str, ip: str) -> str:
    return f"{ip}|{(username or '').lower()}"


def is_locked_out(username: str, ip: str) -> tuple[bool, int]:
    key = _attempt_key(username, ip)
    now = time.time()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT failures, first_attempt, locked_until FROM login_attempts WHERE attempt_key = ?",
            (key,),
        ).fetchone()
    if not row:
        return False, 0
    if float(row["locked_until"]) > now:
        return True, int(float(row["locked_until"]) - now)
    if now - float(row["first_attempt"]) > WINDOW_SECONDS:
        with db.connect() as conn:
            conn.execute("DELETE FROM login_attempts WHERE attempt_key = ?", (key,))
    return False, 0


def _record_login_failure(key: str) -> int:
    now = time.time()
    with _lock, db.connect() as conn:
        row = conn.execute(
            "SELECT failures, first_attempt FROM login_attempts WHERE attempt_key = ?",
            (key,),
        ).fetchone()
        if not row or now - float(row["first_attempt"]) > WINDOW_SECONDS:
            failures = 1
            first = now
        else:
            failures = int(row["failures"]) + 1
            first = float(row["first_attempt"])
        locked_until = now + LOCKOUT_SECONDS if failures >= MAX_ATTEMPTS else 0.0
        conn.execute(
            """
            INSERT INTO login_attempts(attempt_key, failures, first_attempt, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(attempt_key) DO UPDATE SET
                failures=excluded.failures,
                first_attempt=excluded.first_attempt,
                locked_until=excluded.locked_until
            """,
            (key, failures, first, locked_until),
        )
        return failures


def verify_credentials(username: str, password: str, ip: str, totp_code: str = "") -> tuple[bool, str, dict | None]:
    locked, rem = is_locked_out(username, ip)
    if locked:
        return False, f"Terlalu banyak percobaan gagal. Coba lagi dalam {rem} detik.", None

    entry = get_user(username)
    if entry and entry.get("password_hash"):
        valid = check_password_hash(entry["password_hash"], password)
    else:
        check_password_hash(_hash_password("dummy-timing-shield"), password)
        valid = False

    key = _attempt_key(username, ip)
    if valid and entry and entry.get("totp_enabled"):
        if not totp_code:
            return False, "Kode 2FA TOTP 6 digit diperlukan.", {"need_totp": True}
        if not verify_totp(entry.get("totp_secret") or "", totp_code):
            _record_login_failure(key)
            security.append_audit("auth", f"2FA gagal untuk '{username}' dari {ip}", actor="anonymous")
            return False, "Kode 2FA TOTP tidak valid.", {"need_totp": True}

    if valid and entry:
        with db.connect() as conn:
            conn.execute("DELETE FROM login_attempts WHERE attempt_key = ?", (key,))
        security.append_audit("auth", f"Login berhasil dari {ip} (role={entry['role']})", actor=username)
        return True, "OK", {"username": entry["username"], "role": entry["role"]}

    _record_login_failure(key)
    security.append_audit("auth", f"Login gagal untuk '{username}' dari {ip}", actor="anonymous")
    return False, "Username atau password salah.", None


# ---------------------------------------------------------------------------
# Session Registry & Revocation (SQLite `sessions`)
# ---------------------------------------------------------------------------
def create_session_record(username: str, ip: str, user_agent: str) -> str:
    sid = secrets.token_hex(24)
    now = _now()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO sessions(sid, username, ip, user_agent, created_at, last_seen, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, 0)",
            (sid, username, ip, (user_agent or "")[:200], now, now),
        )
    return sid


def touch_session(sid: str | None) -> bool:
    if not sid:
        return False
    with db.connect() as conn:
        row = conn.execute("SELECT revoked FROM sessions WHERE sid = ?", (sid,)).fetchone()
        if not row or int(row["revoked"]) != 0:
            return False
        conn.execute("UPDATE sessions SET last_seen = ? WHERE sid = ?", (_now(), sid))
    return True


def revoke_session(sid: str, actor: str = "admin") -> None:
    with db.connect() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sid,))
    security.append_audit("auth", f"Sesi {sid[:10]}… dicabut", actor=actor)


def list_sessions(limit: int = 30) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT sid, username, ip, user_agent, created_at, last_seen, revoked "
            "FROM sessions ORDER BY last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "sid": r["sid"],
            "username": r["username"],
            "ip": r["ip"],
            "user_agent": r["user_agent"],
            "created_at": r["created_at"],
            "last_seen": r["last_seen"],
            "revoked": bool(r["revoked"]),
        }
        for r in rows
    ]


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "init"
    if cmd == "init":
        user, pwd = ensure_default_admin()
        if pwd:
            print(f"Akun admin dibuat: {user} / {pwd}")
            print(f"Tersimpan aman di: {config.INITIAL_ADMIN_FILE}")
        else:
            eng = "PostgreSQL" if config.is_postgres() else "SQLite"
            print(f"Akun admin sudah ada di {eng}: {user}")
    elif cmd == "set-password":
        if len(sys.argv) < 4:
            print("Penggunaan: python -m shared.auth set-password <username> <password>", file=sys.stderr)
            sys.exit(1)
        set_password(sys.argv[2], sys.argv[3])
        eng = "PostgreSQL" if config.is_postgres() else "SQLite"
        print(f"Password untuk '{sys.argv[2]}' berhasil diperbarui di {eng}.")
    elif cmd == "show-initial":
        if config.INITIAL_ADMIN_FILE.exists():
            print(config.INITIAL_ADMIN_FILE.read_text(encoding="utf-8").strip())
        else:
            names = [u["username"] for u in list_users()]
            eng = "PostgreSQL" if config.is_postgres() else "SQLite"
            print(f"Akun {eng} terdaftar: {', '.join(names)} (password ter-hash aman)." if names else "Belum ada akun.")
    else:
        print(f"Perintah tidak dikenal: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
