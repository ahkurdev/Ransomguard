"""shared/auth.py — Autentikasi pengguna RansomGuard berbasis SQLite.

Fitur keamanan:
- Tabel `users` di SQLite (`STATE_DIR/ransomguard.db`, izin 0600).
- Hashing password `scrypt` (fallback `pbkdf2:sha256:600000`).
- Lockout otomatis brute-force (5 kegagalan beruntun -> blokir 5 menit).
- Inisialisasi otomatis akun admin dengan password kuat acak bila belum ada.
"""
from __future__ import annotations

import os
import secrets
import sys
import threading
import time
from datetime import datetime

from werkzeug.security import check_password_hash, generate_password_hash

from shared import config, db, security

_lock = threading.Lock()
_failures: dict[str, list[float]] = {}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
WINDOW_SECONDS = 300


def _hash_password(password: str) -> str:
    try:
        return generate_password_hash(password, method="scrypt")
    except ValueError:
        return generate_password_hash(password, method="pbkdf2:sha256:600000")


def _list_usernames() -> list[str]:
    with db.connect() as conn:
        rows = conn.execute("SELECT username FROM users ORDER BY id ASC").fetchall()
    return [str(r["username"]) for r in rows]


def _get_user(username: str) -> dict | None:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT username, password_hash, role, created_at, updated_at FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def ensure_default_admin() -> tuple[str, str | None]:
    """Pastikan minimal satu akun admin ada di SQLite."""
    with _lock:
        names = _list_usernames()
        if names:
            return names[0], None

        username = os.environ.get("RANSOMGUARD_ADMIN_USER", "admin").strip() or "admin"
        env_pass = os.environ.get("RANSOMGUARD_ADMIN_PASS", "").strip()
        password = env_pass if env_pass else secrets.token_urlsafe(12)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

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
        security.append_audit("auth", f"Akun admin awal '{username}' dibuat di SQLite", actor="system")
        return username, password


def set_password(username: str, password: str, role: str = "admin") -> None:
    if len(password) < 8:
        raise ValueError("Password minimal 8 karakter.")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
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
            (username, pw_hash, role, now, now),
        )
    if config.INITIAL_ADMIN_FILE.exists():
        try:
            config.INITIAL_ADMIN_FILE.unlink()
        except OSError:
            pass
    security.append_audit("auth", f"Password untuk akun '{username}' diperbarui", actor=username)


def _attempt_key(username: str, ip: str) -> str:
    return f"{ip}|{username.lower()}"


def is_locked_out(username: str, ip: str) -> tuple[bool, int]:
    key = _attempt_key(username, ip)
    now = time.time()
    with _lock:
        attempts = [t for t in _failures.get(key, []) if now - t < WINDOW_SECONDS]
        _failures[key] = attempts
        if len(attempts) >= MAX_ATTEMPTS:
            remaining = int(LOCKOUT_SECONDS - (now - attempts[-1]))
            if remaining > 0:
                return True, remaining
            _failures.pop(key, None)
    return False, 0


def verify_credentials(username: str, password: str, ip: str) -> tuple[bool, str]:
    locked, rem = is_locked_out(username, ip)
    if locked:
        return False, f"Terlalu banyak percobaan gagal. Coba lagi dalam {rem} detik."

    entry = _get_user(username)
    if entry and entry.get("password_hash"):
        valid = check_password_hash(entry["password_hash"], password)
    else:
        check_password_hash(_hash_password("dummy-timing-shield"), password)
        valid = False

    key = _attempt_key(username, ip)
    with _lock:
        if valid:
            _failures.pop(key, None)
        else:
            now = time.time()
            attempts = [t for t in _failures.get(key, []) if now - t < WINDOW_SECONDS]
            attempts.append(now)
            _failures[key] = attempts

    if valid:
        security.append_audit("auth", f"Login berhasil dari {ip}", actor=username)
        return True, "OK"
    security.append_audit("auth", f"Login gagal untuk '{username}' dari {ip}", actor="anonymous")
    return False, "Username atau password salah."


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "init"
    if cmd == "init":
        user, pwd = ensure_default_admin()
        if pwd:
            print(f"Akun admin dibuat di SQLite: {user} / {pwd}")
            print(f"Tersimpan aman di: {config.INITIAL_ADMIN_FILE}")
        else:
            print(f"Akun admin sudah ada di SQLite: {user} ({config.DB_FILE})")
    elif cmd == "set-password":
        if len(sys.argv) < 4:
            print("Penggunaan: python -m shared.auth set-password <username> <password>", file=sys.stderr)
            sys.exit(1)
        set_password(sys.argv[2], sys.argv[3])
        print(f"Password untuk '{sys.argv[2]}' berhasil diperbarui di SQLite.")
    elif cmd == "show-initial":
        if config.INITIAL_ADMIN_FILE.exists():
            print(config.INITIAL_ADMIN_FILE.read_text(encoding="utf-8").strip())
        else:
            names = _list_usernames()
            if names:
                print(f"Akun SQLite terdaftar: {', '.join(names)} (password ter-hash aman).")
            else:
                print("Belum ada akun admin. Jalankan: python -m shared.auth init")
    else:
        print(f"Perintah tidak dikenal: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
