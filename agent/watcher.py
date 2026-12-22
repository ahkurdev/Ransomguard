"""agent/watcher.py — Blue Team Engine: pemantau zona DATA_DIR real-time.

Mendukung dua backend pemantauan:
- inotify (watchdog Observer bawaan Linux)
- polling (PollingObserver — cocok untuk server Linux headless, NFS, SMB, container)

Mengenali upload sah dari dashboard lewat tanda tangan SHA-256 + HMAC-SHA256
di manifest.json sehingga tidak menimbulkan false positive saat user mengupload file.
"""
from __future__ import annotations

import argparse
import logging
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.polling import PollingObserver

from agent import responder
from agent.detector import Detector
from agent.notifier import send_alert
from shared import config, security, state

BASE_DIR = config.APP_DIR
TARGET_DIR = config.DATA_DIR
BACKUP_DIR = config.BACKUP_DIR

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("ransomguard.watcher")


def collect_canaries() -> set[Path]:
    canaries = set()
    if not TARGET_DIR.exists():
        return canaries
    for path in TARGET_DIR.rglob("!_canary_*"):
        if path.is_file():
            canaries.add(path)
    return canaries


class RansomGuardHandler(FileSystemEventHandler):
    def __init__(self, detector: Detector, attributor: responder.PidAttributor):
        self.detector = detector
        self.attributor = attributor
        self.responding = False
        self.attack_active = False
        self.incident_done = False
        self.manual_alarm_fired = False
        self.manual_repeat = False

    def _rel_path(self, path: Path) -> str | None:
        try:
            return str(path.resolve().relative_to(TARGET_DIR.resolve())).replace("\\", "/")
        except Exception:
            return None

    def _is_authorized_upload(self, path: Path) -> bool:
        """True jika file berada di uploads/ dan SHA-256 + HMAC-SHA256 cocok di manifest."""
        if not path.exists() or not path.is_file():
            return False
        if path.name.startswith("!_canary_"):
            return False
        rel = self._rel_path(path)
        if not rel or not rel.startswith("uploads/"):
            return False
        return security.is_trusted_file(rel, path)

    def _handle(self, src_path: str) -> None:
        path = Path(src_path)
        if path.is_dir():
            return
        if self.responding or self.incident_done:
            return

        # Abaikan event upload sah dari dashboard (sudah diverifikasi HMAC di manifest)
        if self._is_authorized_upload(path):
            log.info("Upload terverifikasi HMAC diabaikan dari alarm: %s", path.name)
            return

        if not self.detector.is_auto():
            if self.manual_alarm_fired:
                return
            if self.detector.register_change(path):
                self.manual_alarm_fired = True
                state.set_status(state.STATUS_SERANGAN, detected_at=state._now())
                state.add_event(
                    "deteksi",
                    f"{self.detector.trigger_reason} — berkas pemicu: {path.name}. "
                    "Mode MANUAL: menunggu tombol Pulihkan di dashboard.",
                    filename=path.name,
                )
            return

        if self.attack_active:
            self._start_response(path)
            return

        if self.detector.register_change(path):
            self._start_response(path)

    def _start_response(self, trigger_path: Path) -> None:
        self.responding = True
        thread = threading.Thread(target=self._respond_safe, args=(trigger_path,), daemon=True)
        thread.start()

    def _respond_safe(self, trigger_path: Path) -> None:
        try:
            self._respond(trigger_path)
        except Exception as exc:
            log.exception("Respons gagal tak terduga: %s", exc)
            state.add_event("respons", f"Respons gagal tak terduga ({exc}) — agen tetap siaga")
            self.attack_active = True
            self.responding = False

    def on_modified(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def _respond(self, trigger_path: Path) -> None:
        detected_at = time.time()
        latency = detected_at - (self.detector.first_change_at or detected_at)

        if not self.manual_repeat:
            state.set_status(state.STATUS_SERANGAN, detected_at=state._now())
            state.add_event(
                "deteksi",
                f"{self.detector.trigger_reason} — berkas pemicu: {trigger_path.name} "
                f"(latensi deteksi {latency:.2f} dtk)",
                filename=trigger_path.name,
            )
            send_alert(
                f"Serangan terdeteksi! {self.detector.trigger_reason}. "
                f"Berkas pemicu: {trigger_path.name}"
            )
        self.manual_repeat = False

        pid: int | None = None
        killed = False
        for attempt in range(1, 7):
            pid = self.attributor.find_attacker(timeout=3.0)
            if pid is not None:
                killed = responder.kill_pid(pid)
                state.add_event(
                    "respons",
                    f"Proses pelaku PID {pid} {'dihentikan' if killed else 'gagal dihentikan'} (percobaan {attempt})",
                    pid=pid,
                )
            if responder.wait_until_quiet(quiet_seconds=0.8, timeout=3.0):
                break
            state.add_event("respons", "Serangan masih berjalan — mengulang pencarian pelaku…")
        else:
            self.attack_active = True
            self.responding = False
            state.add_event("respons", "Pelaku belum berhenti — agen tetap siaga dan akan mencoba lagi")
            log.warning("Pelaku belum berhenti setelah 6 percobaan; agen tetap siaga.")
            return

        self.attack_active = False
        if pid is None:
            state.add_event("respons", "Pelaku berhenti sendiri sebelum PID teridentifikasi")

        encrypted_before_kill = responder.count_locked_files()
        state.add_event(
            "respons",
            f"Berkas terenkripsi sebelum pelaku berhenti: {encrypted_before_kill}",
        )

        # Pulihkan dari vault BACKUP_DIR yang terpisah dari DATA_DIR
        restored = responder.restore_from_backup()
        state.add_event(
            "pemulihan",
            f"{len(restored)} berkas dipulihkan dari vault backup terpisah ({BACKUP_DIR.name})",
        )

        # Verifikasi ketat SHA-256 + HMAC-SHA256 + audit chain
        audit = responder.verify_integrity_full()
        integrity = audit["data_percent"]
        state.add_event(
            "verifikasi",
            f"SHA-256 + HMAC-SHA256: DATA {integrity:.1f}%, BACKUP {audit['backup_percent']:.1f}%, "
            f"Manifest HMAC {'VALID' if audit['manifest_valid'] else 'INVALID'}, "
            f"Audit Chain {'VALID' if audit['audit_chain_valid'] else 'INVALID'}",
        )

        state.set_status(
            state.STATUS_TERPULIHKAN,
            recovered_at=state._now(),
            killed_pid=pid if killed else None,
            files_encrypted_before_kill=encrypted_before_kill,
            integrity_percent=integrity,
            backup_integrity_percent=audit["backup_percent"],
            manifest_valid=audit["manifest_valid"],
            audit_chain_valid=audit["audit_chain_valid"],
            hmac_ok=bool(audit["manifest_valid"] and audit["data_percent"] == 100.0 and audit["backup_percent"] == 100.0),
        )
        send_alert(
            f"Pemulihan selesai. Pelaku PID {pid} dihentikan, "
            f"{encrypted_before_kill} berkas sempat terenkripsi, "
            f"integritas DATA {integrity:.1f}% / BACKUP {audit['backup_percent']:.1f}%."
        )
        log.info("Respons selesai. Status: TERPULIHKAN (integritas %.1f%%)", integrity)
        self.incident_done = True
        self.responding = False
        self.manual_alarm_fired = False
        self.manual_repeat = False


def _command_loop(handler: RansomGuardHandler, attributor: responder.PidAttributor) -> None:
    while True:
        cmd = state.consume_command()
        if cmd == "attack":
            state.add_event("info", "Serangan simulasi dipicu dari dashboard")
            handler.incident_done = False
            handler.manual_alarm_fired = False
            subprocess.Popen(
                [sys.executable, str(BASE_DIR / "simulator" / "simulasi_ransom.py"), "--delay", "0.3"],
                cwd=str(BASE_DIR),
            )
        elif cmd == "respond":
            if handler.manual_alarm_fired and not handler.responding:
                handler.manual_alarm_fired = False
                handler.manual_repeat = True
                handler.responding = True
                state.add_event("respons", "Respons MANUAL dipicu dari dashboard — menghentikan pelaku & memulihkan berkas")
                threading.Thread(target=handler._respond_safe, args=(Path("manual"),), daemon=True).start()
            else:
                state.add_event("info", "Tidak ada insiden aktif — tombol Pulihkan diabaikan")
        elif cmd == "reset":
            subprocess.run([sys.executable, str(BASE_DIR / "setup_target.py")], cwd=str(BASE_DIR))
            handler.detector.canary_paths = {p.resolve() for p in collect_canaries()}
            handler.incident_done = False
            handler.manual_alarm_fired = False
            handler.attack_active = False
            state.add_event("info", "Sistem direset dari dashboard (file upload dipertahankan) — status AMAN")
        time.sleep(0.5)


def main() -> None:
    parser = argparse.ArgumentParser(description="RansomGuard Watcher Agent")
    parser.add_argument("--mode", choices=("auto", "inotify", "polling"), default="auto")
    parser.add_argument("--interval", type=float, default=1.0, help="Interval polling (detik).")
    args = parser.parse_args()

    config.ensure_zones()
    if not TARGET_DIR.exists() or not BACKUP_DIR.exists():
        log.error("Zona DATA_DIR / BACKUP_DIR belum siap. Jalankan dulu: python setup_target.py")
        sys.exit(1)

    canaries = collect_canaries()
    if not canaries:
        log.error("File canary tidak ditemukan di %s. Jalankan dulu: python setup_target.py", TARGET_DIR)
        sys.exit(1)

    cur = state.read_state()
    if not cur.get("events"):
        state.reset_state()
    state.add_event(
        "info",
        f"Agen RansomGuard aktif ({args.mode}) memantau {TARGET_DIR} ({len(canaries)} canary, backup terpisah)",
    )
    log.info(
        "RansomGuard aktif. DATA=%s | BACKUP=%s | %d canary | mode=%s",
        TARGET_DIR,
        BACKUP_DIR,
        len(canaries),
        args.mode,
    )

    attributor = responder.PidAttributor()
    attributor.start()

    handler = RansomGuardHandler(Detector(canaries, mode=state.read_state().get("mode", "auto")), attributor)
    observer = PollingObserver(timeout=args.interval) if args.mode == "polling" else Observer()
    observer.schedule(handler, str(TARGET_DIR), recursive=True)
    observer.start()

    threading.Thread(target=_command_loop, args=(handler, attributor), daemon=True).start()

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        log.info("Agen dihentikan oleh pengguna.")
    finally:
        attributor.stop()
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
