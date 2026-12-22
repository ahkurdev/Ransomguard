"""shared/security.py — Lapisan kriptografi SHA-256 + HMAC-SHA256 + Fernet Vault Encryption.

Fitur:
1. Manajemen 3 kunci terpisah di `SECRET_DIR` (izin 0600):
   - `hmac.key`   : tanda tangan HMAC-SHA256 (manifest, audit chain, CSRF, API poller)
   - `backup.key` : kunci enkripsi vault backup at-rest (Fernet AES-128-CBC + HMAC-SHA256)
   - `flask.key`  : secret session cookie Flask
2. SHA-256 & HMAC-SHA256 per berkas, record SQLite, manifest keseluruhan, dan rantai audit.
3. Enkripsi & dekripsi otomatis salinan vault backup (`RGE1:` envelope).
4. Anti-replay API signature (timestamp TTL + nonce cache SQLite).
5. Deteksi ekstensi file berisiko & sanitasi nama file anti path traversal.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from shared import config, db

_lock = threading.Lock()
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._\-() ]+")
BACKUP_ENC_MAGIC = b"RGE1:"


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _write_private_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    if os.name == "posix":
        try:
            path.chmod(0o600)
        except OSError:
            pass


def _write_atomic_json(path: Path, obj: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    if os.name == "posix":
        try:
            path.chmod(mode)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Manajemen kunci 256-bit (HMAC, Backup Vault Encryption, Flask)
# ---------------------------------------------------------------------------
def get_hmac_key() -> bytes:
    env_key = os.environ.get("RANSOMGUARD_HMAC_KEY", "").strip()
    if env_key:
        if len(env_key) == 64:
            try:
                return bytes.fromhex(env_key)
            except ValueError:
                pass
        return hashlib.sha256(env_key.encode("utf-8")).digest()

    config.ensure_zones()
    if config.HMAC_KEY_FILE.exists():
        raw = config.HMAC_KEY_FILE.read_text(encoding="utf-8").strip()
        try:
            key = bytes.fromhex(raw)
            if len(key) >= 32:
                return key
        except ValueError:
            pass
    key = secrets.token_bytes(32)
    _write_private_bytes(config.HMAC_KEY_FILE, (key.hex() + "\n").encode("utf-8"))
    return key


def get_backup_key() -> bytes:
    env_key = os.environ.get("RANSOMGUARD_BACKUP_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    config.ensure_zones()
    if config.BACKUP_KEY_FILE.exists():
        raw = config.BACKUP_KEY_FILE.read_bytes().strip()
        if raw:
            return raw
    key = Fernet.generate_key()
    _write_private_bytes(config.BACKUP_KEY_FILE, key + b"\n")
    return key


def get_flask_secret() -> str:
    env_secret = os.environ.get("RANSOMGUARD_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret
    config.ensure_zones()
    if config.FLASK_KEY_FILE.exists():
        val = config.FLASK_KEY_FILE.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    val = secrets.token_hex(32)
    _write_private_bytes(config.FLASK_KEY_FILE, (val + "\n").encode("utf-8"))
    return val


def key_fingerprint() -> str:
    return hashlib.sha256(get_hmac_key()).hexdigest()[:16]


def backup_key_fingerprint() -> str:
    return hashlib.sha256(get_backup_key()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Enkripsi vault backup at-rest (Fernet AES-128-CBC + HMAC-SHA256)
# ---------------------------------------------------------------------------
def encrypt_backup_bytes(plaintext: bytes) -> bytes:
    token = Fernet(get_backup_key()).encrypt(plaintext)
    return BACKUP_ENC_MAGIC + token


def is_encrypted_backup_bytes(raw: bytes) -> bool:
    return raw.startswith(BACKUP_ENC_MAGIC)


def read_backup_bytes(backup_path: Path) -> tuple[bytes, bool]:
    """Baca salinan backup (otomatis dekripsi bila terenkripsi `RGE1:`).

    Returns: (plaintext_bytes, was_encrypted)
    """
    raw = backup_path.read_bytes()
    if raw.startswith(BACKUP_ENC_MAGIC):
        token = raw[len(BACKUP_ENC_MAGIC):]
        try:
            return Fernet(get_backup_key()).decrypt(token), True
        except InvalidToken as exc:
            raise ValueError("Kunci backup tidak cocok atau berkas vault terenkripsi rusak!") from exc
    return raw, False


# ---------------------------------------------------------------------------
# SHA-256 & HMAC-SHA256
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hmac_sha256_hex(message: str | bytes, key: bytes | None = None) -> str:
    k = get_hmac_key() if key is None else key
    raw = message.encode("utf-8") if isinstance(message, str) else message
    return hmac.new(k, raw, hashlib.sha256).hexdigest()


def hmac_sha256_bytes(data: bytes, key: bytes | None = None) -> str:
    k = get_hmac_key() if key is None else key
    return hmac.new(k, data, hashlib.sha256).hexdigest()


def hmac_sha256_file(path: Path, key: bytes | None = None) -> str:
    k = get_hmac_key() if key is None else key
    mac = hmac.new(k, digestmod=hashlib.sha256)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            mac.update(chunk)
    return mac.hexdigest()


def compare_digest_safe(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def is_risky_filename(name: str) -> bool:
    _, dot, ext = name.rpartition(".")
    return bool(dot and f".{ext.lower()}" in config.RISKY_EXTENSIONS)


# ---------------------------------------------------------------------------
# Manifest bertanda tangan di SQLite
# ---------------------------------------------------------------------------
def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _row_to_record(row: Any) -> dict[str, Any]:
    keys = row.keys()
    return {
        "rel_path": row["rel_path"],
        "size": int(row["size"]),
        "sha256": row["sha256"],
        "file_hmac": row["file_hmac"],
        "kind": row["kind"],
        "original_name": row["original_name"],
        "folder": row["folder"] if "folder" in keys else "Umum",
        "version": int(row["version"]) if "version" in keys else 1,
        "is_risky": bool(row["is_risky"]) if "is_risky" in keys else False,
        "encrypted_backup": bool(row["encrypted_backup"]) if "encrypted_backup" in keys else False,
        "file_id": row["file_id"],
        "mime_type": row["mime_type"],
        "uploaded_by": row["uploaded_by"],
        "uploaded_at": row["uploaded_at"],
        "record_hmac": row["record_hmac"],
    }


def _db_label() -> str:
    return "PostgreSQL" if config.is_postgres() else "SQLite"


def _compute_manifest_hmac(files: dict[str, dict[str, Any]], updated_at: str) -> str:
    body = {
        "version": 4,
        "storage": "SQLite",
        "algorithm": "SHA-256 + HMAC-SHA256",
        "key_fingerprint": key_fingerprint(),
        "updated_at": updated_at,
        "files": {k.replace("\\", "/"): v for k, v in sorted(files.items())},
    }
    return hmac_sha256_hex(_canonical_json(body))


def _record_body_for_hmac(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "rel_path": rec["rel_path"].replace("\\", "/"),
        "size": int(rec["size"]),
        "sha256": rec["sha256"],
        "file_hmac": rec["file_hmac"],
        "kind": rec["kind"],
        "original_name": rec["original_name"],
        "folder": rec.get("folder", "Umum"),
        "version": int(rec.get("version", 1)),
        "is_risky": bool(rec.get("is_risky", False)),
        "encrypted_backup": bool(rec.get("encrypted_backup", False)),
        "file_id": rec.get("file_id", ""),
        "mime_type": rec.get("mime_type", "application/octet-stream"),
        "uploaded_by": rec.get("uploaded_by", "system"),
        "uploaded_at": rec.get("uploaded_at", ""),
    }


def build_file_record(
    rel_path: str,
    full_path: Path,
    *,
    kind: str = "dummy",
    original_name: str | None = None,
    folder: str = "Umum",
    version: int = 1,
    encrypted_backup: bool = False,
    file_id: str | None = None,
    mime_type: str = "application/octet-stream",
    uploaded_by: str = "system",
    uploaded_at: str | None = None,
) -> dict[str, Any]:
    orig = original_name or Path(rel_path).name
    size = full_path.stat().st_size
    digest = sha256_file(full_path)
    file_mac = hmac_sha256_file(full_path)
    ts = uploaded_at or _now_iso()
    record_body = {
        "rel_path": rel_path.replace("\\", "/"),
        "size": size,
        "sha256": digest,
        "file_hmac": file_mac,
        "kind": kind,
        "original_name": orig,
        "folder": folder,
        "version": int(version),
        "is_risky": is_risky_filename(orig) if kind == "upload" else False,
        "encrypted_backup": bool(encrypted_backup),
        "file_id": file_id or "",
        "mime_type": mime_type,
        "uploaded_by": uploaded_by,
        "uploaded_at": ts,
    }
    record_body["record_hmac"] = hmac_sha256_hex(_canonical_json(record_body))
    return record_body


def verify_file_bytes_against_record(record: dict[str, Any], plaintext: bytes) -> tuple[bool, str]:
    sig = str(record.get("record_hmac", ""))
    expected_sig = hmac_sha256_hex(_canonical_json(_record_body_for_hmac(record)))
    if not compare_digest_safe(sig, expected_sig):
        return False, "record_hmac tidak cocok (baris SQLite dimanipulasi)"
    if len(plaintext) != int(record.get("size", -1)):
        return False, f"ukuran berubah ({len(plaintext)} != {record.get('size')})"
    if not compare_digest_safe(sha256_bytes(plaintext), str(record.get("sha256", ""))):
        return False, "SHA-256 tidak cocok"
    if not compare_digest_safe(hmac_sha256_bytes(plaintext), str(record.get("file_hmac", ""))):
        return False, "HMAC-SHA256 berkas tidak cocok"
    return True, "OK"


def verify_file_record(record: dict[str, Any], target_path: Path, *, is_backup: bool = False) -> tuple[bool, str]:
    if not isinstance(record, dict) or "record_hmac" not in record:
        return False, "record tidak valid / tanpa HMAC"
    if not target_path.exists():
        return False, "berkas hilang"
    if is_backup:
        try:
            plaintext, _ = read_backup_bytes(target_path)
        except Exception as exc:
            return False, str(exc)
        return verify_file_bytes_against_record(record, plaintext)

    sig = str(record.get("record_hmac", ""))
    expected_sig = hmac_sha256_hex(_canonical_json(_record_body_for_hmac(record)))
    if not compare_digest_safe(sig, expected_sig):
        return False, "record_hmac tidak cocok (baris SQLite dimanipulasi)"
    actual_size = target_path.stat().st_size
    if actual_size != int(record.get("size", -1)):
        return False, f"ukuran berubah ({actual_size} != {record.get('size')})"
    if not compare_digest_safe(sha256_file(target_path), str(record.get("sha256", ""))):
        return False, "SHA-256 tidak cocok"
    if not compare_digest_safe(hmac_sha256_file(target_path), str(record.get("file_hmac", ""))):
        return False, "HMAC-SHA256 berkas tidak cocok"
    return True, "OK"


def _persist_manifest_meta(conn: Any, files: dict[str, dict[str, Any]]) -> dict[str, Any]:
    updated_at = _now_iso()
    normalized = {k.replace("\\", "/"): v for k, v in sorted(files.items())}
    manifest_hmac = _compute_manifest_hmac(normalized, updated_at)
    pairs = {
        "manifest_version": "4",
        "manifest_algorithm": "SHA-256 + HMAC-SHA256",
        "manifest_key_fp": key_fingerprint(),
        "manifest_updated_at": updated_at,
        "manifest_hmac": manifest_hmac,
    }
    for k, v in pairs.items():
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (k, v),
        )
    return {
        "version": 4,
        "storage": "SQLite",
        "algorithm": "SHA-256 + HMAC-SHA256",
        "key_fingerprint": key_fingerprint(),
        "updated_at": updated_at,
        "files": normalized,
        "manifest_hmac": manifest_hmac,
    }


def _export_legacy_hashes(files: dict[str, dict[str, Any]]) -> None:
    try:
        legacy = {rel: rec["sha256"] for rel, rec in sorted(files.items())}
        _write_atomic_json(config.HASH_FILE, legacy, mode=0o600)
    except Exception:
        pass


def save_manifest(files: dict[str, dict[str, Any]]) -> dict[str, Any]:
    normalized = {k.replace("\\", "/"): v for k, v in sorted(files.items())}
    with _lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM files;")
            for rel, rec in normalized.items():
                conn.execute(
                    """
                    INSERT INTO files(
                        rel_path, file_id, original_name, folder, size, mime_type,
                        kind, version, is_risky, encrypted_backup,
                        sha256, file_hmac, record_hmac, uploaded_by, uploaded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rel,
                        rec.get("file_id", ""),
                        rec.get("original_name", Path(rel).name),
                        rec.get("folder", "Umum"),
                        int(rec["size"]),
                        rec.get("mime_type", "application/octet-stream"),
                        rec.get("kind", "dummy"),
                        int(rec.get("version", 1)),
                        1 if rec.get("is_risky") else 0,
                        1 if rec.get("encrypted_backup") else 0,
                        rec["sha256"],
                        rec["file_hmac"],
                        rec["record_hmac"],
                        rec.get("uploaded_by", "system"),
                        rec.get("uploaded_at", _now_iso()),
                    ),
                )
            manifest = _persist_manifest_meta(conn, normalized)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    _export_legacy_hashes(normalized)
    return manifest


def load_manifest() -> tuple[dict[str, Any], bool, str]:
    with db.connect() as conn:
        meta_rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta").fetchall()}
        file_rows = conn.execute("SELECT * FROM files ORDER BY rel_path ASC").fetchall()

    files = {row["rel_path"]: _row_to_record(row) for row in file_rows}
    sig = meta_rows.get("manifest_hmac", "")
    updated_at = meta_rows.get("manifest_updated_at", "")
    manifest = {
        "version": 4,
        "storage": "SQLite",
        "algorithm": meta_rows.get("manifest_algorithm", "SHA-256 + HMAC-SHA256"),
        "key_fingerprint": meta_rows.get("manifest_key_fp", key_fingerprint()),
        "updated_at": updated_at,
        "files": files,
        "manifest_hmac": sig,
    }
    if not sig:
        return manifest, False, f"manifest_hmac belum ditandatangani di {_db_label()}"
    expected = _compute_manifest_hmac(files, updated_at)
    if not compare_digest_safe(sig, expected):
        return manifest, False, f"manifest_hmac TIDAK VALID — kemungkinan {_db_label()} dimanipulasi!"
    return manifest, True, "OK"


def upsert_manifest_file(record: dict[str, Any]) -> dict[str, Any]:
    rel = record["rel_path"].replace("\\", "/")
    with _lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO files(
                    rel_path, file_id, original_name, folder, size, mime_type,
                    kind, version, is_risky, encrypted_backup,
                    sha256, file_hmac, record_hmac, uploaded_by, uploaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rel_path) DO UPDATE SET
                    file_id=excluded.file_id,
                    original_name=excluded.original_name,
                    folder=excluded.folder,
                    size=excluded.size,
                    mime_type=excluded.mime_type,
                    kind=excluded.kind,
                    version=excluded.version,
                    is_risky=excluded.is_risky,
                    encrypted_backup=excluded.encrypted_backup,
                    sha256=excluded.sha256,
                    file_hmac=excluded.file_hmac,
                    record_hmac=excluded.record_hmac,
                    uploaded_by=excluded.uploaded_by,
                    uploaded_at=excluded.uploaded_at
                """,
                (
                    rel,
                    record.get("file_id", ""),
                    record.get("original_name", Path(rel).name),
                    record.get("folder", "Umum"),
                    int(record["size"]),
                    record.get("mime_type", "application/octet-stream"),
                    record.get("kind", "dummy"),
                    int(record.get("version", 1)),
                    1 if record.get("is_risky") else 0,
                    1 if record.get("encrypted_backup") else 0,
                    record["sha256"],
                    record["file_hmac"],
                    record["record_hmac"],
                    record.get("uploaded_by", "system"),
                    record.get("uploaded_at", _now_iso()),
                ),
            )
            if record.get("kind") == "upload":
                conn.execute(
                    """
                    INSERT INTO file_versions(
                        file_id, rel_path, original_name, folder, version,
                        size, sha256, file_hmac, uploaded_by, uploaded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.get("file_id", ""),
                        rel,
                        record.get("original_name", Path(rel).name),
                        record.get("folder", "Umum"),
                        int(record.get("version", 1)),
                        int(record["size"]),
                        record["sha256"],
                        record["file_hmac"],
                        record.get("uploaded_by", "system"),
                        record.get("uploaded_at", _now_iso()),
                    ),
                )
            rows = conn.execute("SELECT * FROM files ORDER BY rel_path ASC").fetchall()
            files = {r["rel_path"]: _row_to_record(r) for r in rows}
            manifest = _persist_manifest_meta(conn, files)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    _export_legacy_hashes(files)
    return manifest


def remove_manifest_file(rel_path: str) -> dict[str, Any]:
    rel = rel_path.replace("\\", "/")
    with _lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM files WHERE rel_path = ?", (rel,))
            rows = conn.execute("SELECT * FROM files ORDER BY rel_path ASC").fetchall()
            files = {r["rel_path"]: _row_to_record(r) for r in rows}
            manifest = _persist_manifest_meta(conn, files)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    _export_legacy_hashes(files)
    return manifest


def is_trusted_file(rel_path: str, file_path: Path) -> bool:
    rel = rel_path.replace("\\", "/")
    manifest, valid, _ = load_manifest()
    if not valid:
        return False
    rec = (manifest.get("files") or {}).get(rel)
    if not rec:
        return False
    ok, _ = verify_file_record(rec, file_path, is_backup=False)
    return ok


# ---------------------------------------------------------------------------
# Tamper-evident Audit Log Chain di SQLite
# ---------------------------------------------------------------------------
def append_audit(
    kind: str,
    message: str,
    *,
    filename: str | None = None,
    pid: int | None = None,
    actor: str = "system",
) -> dict[str, Any]:
    with _lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            last = conn.execute(
                "SELECT seq, entry_sha256 FROM audit_logs ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_sha256"]) if last else ("0" * 64)
            next_seq = int(last["seq"]) + 1 if last else 1
            ts = _now_iso()
            body = {
                "seq": next_seq,
                "time": ts,
                "kind": kind,
                "message": message,
                "file": filename,
                "pid": pid,
                "actor": actor,
                "prev_hash": prev_hash,
            }
            canon = _canonical_json(body)
            entry_sha = sha256_bytes(canon.encode("utf-8"))
            entry_mac = hmac_sha256_hex(canon + "|" + entry_sha)
            conn.execute(
                """
                INSERT INTO audit_logs(
                    seq, time, kind, message, file, pid, actor,
                    prev_hash, entry_sha256, entry_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts, kind, message, filename, pid, actor, prev_hash, entry_sha, entry_mac),
            )
            conn.execute("COMMIT;")
            return {**body, "entry_sha256": entry_sha, "entry_hmac": entry_mac}
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def verify_audit_chain() -> tuple[bool, int, str]:
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
    if not rows:
        return True, 0, "Audit log kosong"

    prev_hash = "0" * 64
    for row in rows:
        if row["prev_hash"] != prev_hash:
            return False, len(rows), f"Rantai hash putus di seq #{row['seq']}"
        body = {
            "seq": int(row["seq"]),
            "time": row["time"],
            "kind": row["kind"],
            "message": row["message"],
            "file": row["file"],
            "pid": row["pid"],
            "actor": row["actor"],
            "prev_hash": row["prev_hash"],
        }
        canon = _canonical_json(body)
        if not compare_digest_safe(row["entry_sha256"], sha256_bytes(canon.encode("utf-8"))):
            return False, len(rows), f"SHA-256 tidak cocok di seq #{row['seq']}"
        if not compare_digest_safe(row["entry_hmac"], hmac_sha256_hex(canon + "|" + row["entry_sha256"])):
            return False, len(rows), f"HMAC-SHA256 tidak cocok di seq #{row['seq']}"
        prev_hash = row["entry_sha256"]
    return True, len(rows), f"{len(rows)} entri {_db_label()} terverifikasi utuh"


# ---------------------------------------------------------------------------
# Penandatanganan Request API (Poller Linux <-> Dashboard) + anti-replay SQLite
# ---------------------------------------------------------------------------
def sign_request_headers(method: str, path: str, body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    body_hash = sha256_bytes(body)
    canonical = f"{method.upper()}|{path}|{ts}|{nonce}|{body_hash}"
    sig = hmac_sha256_hex(canonical)
    return {
        "X-RG-Timestamp": ts,
        "X-RG-Nonce": nonce,
        "X-RG-Signature": sig,
        "X-RG-Body-SHA256": body_hash,
    }


def _check_and_record_nonce(nonce: str, ts: int) -> bool:
    cutoff = int(time.time()) - (config.SIGNATURE_TTL_SECONDS * 2)
    with _lock, db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM nonces WHERE ts < ?", (cutoff,))
            exists = conn.execute("SELECT 1 FROM nonces WHERE nonce = ?", (nonce,)).fetchone()
            if exists:
                conn.execute("ROLLBACK;")
                return False
            conn.execute("INSERT INTO nonces(nonce, ts) VALUES (?, ?)", (nonce, ts))
            conn.execute("COMMIT;")
            return True
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def verify_request_signature(method: str, path: str, body: bytes, headers: Any) -> tuple[bool, str]:
    ts_raw = (headers.get("X-RG-Timestamp") or "").strip()
    nonce = (headers.get("X-RG-Nonce") or "").strip()
    sig = (headers.get("X-RG-Signature") or "").strip()
    body_hdr = (headers.get("X-RG-Body-SHA256") or "").strip()

    if not ts_raw or not nonce or not sig:
        return False, "header HMAC tidak lengkap"
    try:
        ts = int(ts_raw)
    except ValueError:
        return False, "timestamp tidak valid"
    if abs(int(time.time()) - ts) > config.SIGNATURE_TTL_SECONDS:
        return False, "timestamp kadaluarsa"
    actual_body_hash = sha256_bytes(body)
    if body_hdr and not compare_digest_safe(body_hdr, actual_body_hash):
        return False, "body SHA-256 tidak cocok"

    canonical = f"{method.upper()}|{path}|{ts_raw}|{nonce}|{actual_body_hash}"
    expected_sig = hmac_sha256_hex(canonical)
    if not compare_digest_safe(sig, expected_sig):
        return False, "HMAC signature tidak valid"
    if not _check_and_record_nonce(nonce, ts):
        return False, "nonce sudah pernah dipakai (replay attack ditolak)"
    return True, "OK"


# ---------------------------------------------------------------------------
# CSRF Token berbasis HMAC-SHA256
# ---------------------------------------------------------------------------
def generate_csrf_token(session_nonce: str) -> str:
    return hmac_sha256_hex(f"csrf|{session_nonce}")


def verify_csrf_token(session_nonce: str, token: str | None) -> bool:
    if not session_nonce or not token:
        return False
    return compare_digest_safe(generate_csrf_token(session_nonce), token.strip())


# ---------------------------------------------------------------------------
# Sanitasi nama file upload
# ---------------------------------------------------------------------------
def sanitize_original_filename(raw_name: str) -> str:
    base = raw_name.replace("\\", "/").split("/")[-1].replace("\x00", "").strip()
    base = _SAFE_NAME_RE.sub("_", base).strip(". ")
    if not base:
        base = "uploaded_file.bin"
    if len(base) > 120:
        stem, dot, ext = base.rpartition(".")
        base = f"{stem[:100]}.{ext}" if (dot and len(ext) <= 16) else base[:120]
    return base


def safe_storage_extension(original_name: str) -> str:
    _, dot, ext = original_name.rpartition(".")
    if not dot:
        return ".bin"
    cleaned = re.sub(r"[^A-Za-z0-9]", "", ext).lower()[:12]
    return f".{cleaned}" if cleaned else ".bin"
