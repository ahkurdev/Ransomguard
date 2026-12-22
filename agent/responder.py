"""agent/responder.py — Respons insiden, vault backup TERENKRIPSI & verifikasi SHA-256 + HMAC."""
from __future__ import annotations

import logging
import os
import shutil
import stat
import threading
import time
from pathlib import Path

import psutil

from shared import config, security

log = logging.getLogger("ransomguard.responder")

BASE_DIR = config.APP_DIR
TARGET_DIR = config.DATA_DIR
BACKUP_DIR = config.BACKUP_DIR
HASH_FILE = config.HASH_FILE
RANSOM_NOTE = config.RANSOM_NOTE

ALLOWLIST_MARKERS = (
    "agent/watcher.py",
    "agent\\watcher.py",
    "agent/poller.py",
    "agent\\poller.py",
    "dashboard/app.py",
    "dashboard\\app.py",
    "gunicorn",
)
KILL_SCORE_THRESHOLD = 4


def sha256_of(path: Path) -> str:
    return security.sha256_file(path)


class PidAttributor:
    """Atribusi PID pelaku berlapis (open_hits + is_new + path_ref)."""

    def __init__(self, target_dir: Path = TARGET_DIR, scan_interval: float = 0.05):
        self.target_dir = target_dir
        self.scan_interval = scan_interval
        self._own_pid = os.getpid()
        try:
            self._own_ppid = psutil.Process(self._own_pid).ppid()
        except psutil.Error:
            self._own_ppid = None
        self._baseline: set[tuple[int, float]] = set()
        self._open_hits: dict[int, int] = {}
        self._scores: dict[int, int] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._take_baseline()

    def _take_baseline(self) -> None:
        for proc in psutil.process_iter(["pid", "create_time"]):
            try:
                self._baseline.add((proc.info["pid"], proc.info["create_time"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _is_allowlisted(self, proc: psutil.Process) -> bool:
        if proc.pid in (self._own_pid, self._own_ppid):
            return True
        try:
            cmdline = " ".join(proc.cmdline())
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            return False
        return any(marker in cmdline for marker in ALLOWLIST_MARKERS)

    def _scan_once(self) -> None:
        target_str = str(self.target_dir.resolve())
        base_str = str(BASE_DIR.resolve())
        scores: dict[int, int] = {}

        for proc in psutil.process_iter(["pid", "create_time"]):
            pid = proc.info["pid"]
            try:
                if self._is_allowlisted(proc):
                    continue
                score = 0
                is_new = (pid, proc.info["create_time"]) not in self._baseline
                if is_new:
                    try:
                        hits = sum(1 for f in proc.open_files() if f.path.startswith(target_str))
                    except Exception:
                        hits = 0
                    if hits:
                        self._open_hits[pid] = self._open_hits.get(pid, 0) + hits
                    score += self._open_hits.get(pid, 0) * 3
                    score += 2
                    try:
                        argv = proc.cmdline()
                    except Exception:
                        argv = []
                    try:
                        cwd = proc.cwd()
                    except Exception:
                        cwd = ""
                    if self._has_path_reference(argv, cwd, base_str) or self._has_path_reference(argv, cwd, target_str):
                        score += 2
                    elif cwd and (cwd.startswith(base_str + os.sep) or cwd.startswith(target_str + os.sep)):
                        score += 1
                if score:
                    scores[pid] = score
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as exc:
                log.debug("Proses %s dilewati: %s", pid, exc)
                continue

        self._scores = scores

    @staticmethod
    def _has_path_reference(argv: list[str], cwd: str, base_str: str) -> bool:
        base_resolved = str(Path(base_str).resolve())
        for token in argv:
            if not token or " " in token:
                continue
            if token.startswith(base_str) or token.startswith(base_resolved):
                return True
            if "/" in token or "\\" in token:
                if cwd:
                    try:
                        resolved = str((Path(cwd) / token).resolve())
                        if resolved.startswith(base_resolved + os.sep) or resolved == base_resolved:
                            return True
                    except OSError:
                        pass
        return False

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._scan_once()
            except Exception as exc:
                log.error("Pemindaian atribusi gagal: %s", exc)
            self._stop.wait(self.scan_interval)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="pid-attributor")
        self._thread.start()
        log.info("Atribusi PID aktif (baseline %d proses).", len(self._baseline))

    def stop(self) -> None:
        self._stop.set()

    def best_suspect(self) -> tuple[int, int] | None:
        alive = {p: s for p, s in self._scores.items() if psutil.pid_exists(p)}
        if not alive:
            return None

        def rank(pid: int):
            try:
                created = psutil.Process(pid).create_time()
            except psutil.Error:
                created = 0.0
            return (alive[pid], self._open_hits.get(pid, 0), created)

        pid = max(alive, key=rank)
        return pid, alive[pid]

    def find_attacker(self, timeout: float = 3.0) -> int | None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            suspect = self.best_suspect()
            if suspect and suspect[1] >= KILL_SCORE_THRESHOLD:
                log.warning("Pelaku teridentifikasi: PID %s (skor atribusi %d)", suspect[0], suspect[1])
                return suspect[0]
            time.sleep(0.05)
        try:
            self._scan_once()
        except Exception as exc:
            log.error("Pemindaian atribusi langsung gagal: %s", exc)
        suspect = self.best_suspect()
        if suspect and suspect[1] >= KILL_SCORE_THRESHOLD:
            log.warning("Pelaku teridentifikasi (fallback): PID %s (skor %d)", suspect[0], suspect[1])
            return suspect[0]
        return None


def wait_until_quiet(target_dir: Path = TARGET_DIR, quiet_seconds: float = 1.0, timeout: float = 6.0) -> bool:
    last_count = count_locked_files(target_dir)
    quiet_since = time.time()
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(0.1)
        current = count_locked_files(target_dir)
        if current != last_count:
            last_count = current
            quiet_since = time.time()
        elif time.time() - quiet_since >= quiet_seconds:
            return True
    return False


def _wait_gone(proc: psutil.Process, timeout: float) -> bool:
    try:
        proc.wait(timeout=timeout)
        return True
    except psutil.TimeoutExpired:
        try:
            return not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return True


def kill_pid(pid: int) -> bool:
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        if not _wait_gone(proc, 3):
            proc.kill()
            if not _wait_gone(proc, 3):
                log.error("PID %s tidak berhenti setelah SIGKILL", pid)
                return False
        log.warning("Proses pelaku dihentikan: PID %s (%s)", pid, name)
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
        log.error("Gagal menghentikan PID %s: %s", pid, exc)
        return False


def count_locked_files(target_dir: Path = TARGET_DIR) -> int:
    if not target_dir.exists():
        return 0
    return sum(1 for _ in target_dir.rglob("*.locked"))


def _make_writable(path: Path) -> None:
    try:
        path.chmod(path.stat().st_mode | stat.S_IWRITE)
    except OSError:
        pass


def _make_readonly(path: Path) -> None:
    try:
        path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


def backup_single_file(rel_path: str, src_path: Path, backup_dir: Path = BACKUP_DIR) -> tuple[Path, bool]:
    """Salin satu file ke vault backup terpisah (terenkripsi Fernet bila aktif) & kunci 0444."""
    rel = rel_path.replace("\\", "/")
    dst = backup_dir / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        _make_writable(dst)
    plaintext = src_path.read_bytes()
    encrypted = False
    if config.ENCRYPT_BACKUP:
        payload = security.encrypt_backup_bytes(plaintext)
        encrypted = True
    else:
        payload = plaintext
    dst.write_bytes(payload)
    _make_readonly(dst)
    return dst, encrypted


def delete_from_vault_and_data(rel_path: str) -> None:
    rel = rel_path.replace("\\", "/")
    for root in (TARGET_DIR, BACKUP_DIR):
        p = root / rel
        if p.exists():
            _make_writable(p)
            p.unlink()
    security.remove_manifest_file(rel)


def restore_from_backup(target_dir: Path = TARGET_DIR, backup_dir: Path = BACKUP_DIR) -> list[str]:
    """Bersihkan sisa serangan lalu pulihkan (dekripsi otomatis bila terenkripsi) dari vault."""
    restored: list[str] = []
    target_dir.mkdir(parents=True, exist_ok=True)

    for locked in target_dir.rglob("*.locked"):
        try:
            _make_writable(locked)
            locked.unlink()
        except OSError:
            pass
    for note in target_dir.rglob(RANSOM_NOTE):
        try:
            _make_writable(note)
            note.unlink()
        except OSError:
            pass

    if not backup_dir.exists():
        log.error("BACKUP_DIR tidak ditemukan: %s", backup_dir)
        return restored

    db_snap_dir = config.DB_BACKUP_DIR.resolve()
    for src in backup_dir.rglob("*"):
        if not src.is_file():
            continue
        if db_snap_dir in src.resolve().parents or src.resolve() == db_snap_dir:
            continue
        rel = src.relative_to(backup_dir)
        dst = target_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            _make_writable(dst)
        plaintext, _ = security.read_backup_bytes(src)
        dst.write_bytes(plaintext)
        _make_writable(dst)
        restored.append(str(rel).replace("\\", "/"))

    log.info("Pemulihan selesai: %d berkas dipulihkan & didekripsi dari vault %s.", len(restored), backup_dir)
    return restored


def verify_integrity_full(target_dir: Path = TARGET_DIR, backup_dir: Path = BACKUP_DIR) -> dict:
    manifest, manifest_valid, manifest_reason = security.load_manifest()
    files: dict[str, dict] = manifest.get("files") or {}

    total = len(files)
    data_ok = 0
    backup_ok = 0
    enc_count = 0
    issues: list[dict] = []

    for rel, rec in sorted(files.items()):
        d_ok, d_msg = security.verify_file_record(rec, target_dir / rel, is_backup=False)
        b_path = backup_dir / rel
        b_ok, b_msg = security.verify_file_record(rec, b_path, is_backup=True)
        if b_path.exists():
            try:
                if security.is_encrypted_backup_bytes(b_path.read_bytes()[:8]):
                    enc_count += 1
            except OSError:
                pass
        if d_ok:
            data_ok += 1
        else:
            issues.append({"zone": "DATA", "file": rel, "reason": d_msg})
        if b_ok:
            backup_ok += 1
        else:
            issues.append({"zone": "BACKUP", "file": rel, "reason": b_msg})

    audit_ok, audit_count, audit_msg = security.verify_audit_chain()
    data_pct = (data_ok / total * 100.0) if total else 0.0
    backup_pct = (backup_ok / total * 100.0) if total else 0.0
    return {
        "total": total,
        "data_ok": data_ok,
        "data_percent": data_pct,
        "backup_ok": backup_ok,
        "backup_percent": backup_pct,
        "backup_encrypted_count": enc_count,
        "backup_encrypted": bool(total > 0 and enc_count == total),
        "manifest_valid": manifest_valid,
        "manifest_reason": manifest_reason,
        "audit_chain_valid": audit_ok,
        "audit_entries": audit_count,
        "audit_reason": audit_msg,
        "key_fingerprint": security.key_fingerprint(),
        "backup_key_fingerprint": security.backup_key_fingerprint(),
        "issues": issues,
    }


def verify_integrity(target_dir: Path = TARGET_DIR, hash_file: Path = HASH_FILE) -> float:
    res = verify_integrity_full(target_dir=target_dir, backup_dir=BACKUP_DIR)
    if not res["manifest_valid"]:
        log.error("Manifest HMAC tidak valid: %s", res["manifest_reason"])
    for iss in res["issues"]:
        log.error("Integritas GAGAL [%s] %s: %s", iss["zone"], iss["file"], iss["reason"])
    log.info(
        "Verifikasi integritas: DATA %d/%d (%.1f%%), BACKUP %d/%d (%.1f%%, encrypted=%d/%d), Manifest HMAC: %s, Audit Chain: %s",
        res["data_ok"],
        res["total"],
        res["data_percent"],
        res["backup_ok"],
        res["total"],
        res["backup_percent"],
        res["backup_encrypted_count"],
        res["total"],
        "VALID" if res["manifest_valid"] else "INVALID",
        "VALID" if res["audit_chain_valid"] else "INVALID",
    )
    return res["data_percent"]
