"""shared/enterprise.py — Fitur Enterprise Ready untuk deployment online.

Berisi:
1. ClamAV TCP `INSTREAM` malware scanner (aktif bila `RANSOMGUARD_CLAMAV_HOST` diset).
2. Deteksi tipe MIME berbasis magic bytes (tidak sekadar percaya header browser).
3. Sliding-window HTTP rate limiter per IP (login, upload, API).
4. Signed expiring download token berbasis HMAC-SHA256.
5. Pengecekan kuota total penyimpanan `DATA_DIR` / `files`.
6. Structured JSON logging helper untuk aggregator log (Loki/ELK/Datadog).
"""
from __future__ import annotations

import base64
import json
import logging
import socket
import struct
import threading
import time
from collections import deque
from pathlib import Path

from shared import config, db, security

_rl_lock = threading.Lock()
_rl_buckets: dict[str, deque[float]] = {}

_MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b\x08", "application/gzip"),
    (b"Rar!\x1a\x07", "application/x-rar-compressed"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
    (b"MZ", "application/x-msdownload"),
    (b"\x7fELF", "application/x-elf"),
    (b"\x25\x21PS", "application/postscript"),
    (b"SQLite format 3\x00", "application/x-sqlite3"),
]


def sniff_mime(path: Path, fallback: str = "application/octet-stream") -> str:
    """Deteksi MIME sebenarnya dari header magic bytes berkas."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
    except OSError:
        return fallback
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "video/mp4"
    for sig, mime in _MAGIC_SIGNATURES:
        if head.startswith(sig):
            return mime
    # Cek teks UTF-8 sederhana
    if head and b"\x00" not in head:
        try:
            head.decode("utf-8")
            return fallback if fallback.startswith("text/") else "text/plain"
        except UnicodeDecodeError:
            pass
    return fallback


def scan_clamav(path: Path) -> tuple[bool, str]:
    """Pindai berkas ke daemon ClamAV (protokol zINSTREAM).

    Returns: (is_clean, detail_message)
    Jika ClamAV tidak dikonfigurasi (`RANSOMGUARD_CLAMAV_HOST` kosong),
    kembalikan (True, 'ClamAV disabled').
    """
    host = config.CLAMAV_HOST
    if not host:
        return True, "ClamAV disabled"
    try:
        with socket.create_connection((host, config.CLAMAV_PORT), timeout=config.CLAMAV_TIMEOUT) as sock:
            sock.settimeout(config.CLAMAV_TIMEOUT)
            sock.sendall(b"zINSTREAM\x00")
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            resp = b""
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                resp += part
                if b"\x00" in resp or b"\n" in resp:
                    break
            text = resp.replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
            if "FOUND" in text:
                return False, text
            if "OK" in text:
                return True, "OK"
            return False, f"Respons ClamAV tidak dikenali: {text}"
    except Exception as exc:
        # Fail-closed bila ClamAV diaktifkan secara eksplisit tapi unreachable
        return False, f"ClamAV tidak dapat dihubungi ({host}:{config.CLAMAV_PORT}): {exc}"


def check_rate_limit(bucket: str, ip: str, limit_per_min: int) -> tuple[bool, int]:
    """Sliding-window rate limiter per (bucket, ip). Returns (allowed, retry_after_sec)."""
    if limit_per_min <= 0:
        return True, 0
    key = f"{bucket}|{ip}"
    now = time.time()
    cutoff = now - 60.0
    with _rl_lock:
        dq = _rl_buckets.setdefault(key, deque())
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit_per_min:
            retry = max(1, int(60 - (now - dq[0])))
            return False, retry
        dq.append(now)
    return True, 0


def current_storage_used_bytes() -> int:
    with db.connect() as conn:
        row = conn.execute("SELECT COALESCE(SUM(size), 0) FROM files WHERE kind = 'upload'").fetchone()
    return int(list(row.values())[0] if isinstance(row, dict) else row[0])


def check_storage_quota(incoming_bytes: int) -> tuple[bool, int, int]:
    limit = config.MAX_TOTAL_STORAGE_MB * 1024 * 1024
    used = current_storage_used_bytes()
    return (used + incoming_bytes <= limit), used, limit


def create_signed_download_token(file_id: str, ttl_seconds: int | None = None) -> tuple[str, int]:
    ttl = ttl_seconds or config.SIGNED_URL_TTL_SECONDS
    exp = int(time.time()) + int(ttl)
    payload = f"{file_id}|{exp}"
    sig = security.hmac_sha256_hex(f"dl|{payload}")
    raw = f"{payload}|{sig}".encode("utf-8")
    token = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return token, exp


def verify_signed_download_token(file_id: str, token: str) -> tuple[bool, str]:
    try:
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        tok_fid, exp_str, sig = decoded.split("|")
        exp = int(exp_str)
    except Exception:
        return False, "token tidak valid"
    if not security.compare_digest_safe(tok_fid, file_id):
        return False, "token bukan untuk berkas ini"
    if int(time.time()) > exp:
        return False, "token unduhan sudah kadaluarsa"
    expected = security.hmac_sha256_hex(f"dl|{tok_fid}|{exp_str}")
    if not security.compare_digest_safe(sig, expected):
        return False, "tanda tangan token tidak valid"
    return True, "OK"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        return json.dumps(payload, ensure_ascii=False)


def configure_logging() -> None:
    if not config.LOG_JSON:
        return
    root = logging.getLogger()
    for h in root.handlers:
        h.setFormatter(JsonFormatter())
