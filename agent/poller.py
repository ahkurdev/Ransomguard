"""agent/poller.py — Linux Server Poller Agent (SHA-256 + HMAC-SHA256).

Dirancang untuk dipasang sebagai service `systemd` di server Linux (lokal
maupun remote). Poller bekerja dengan dua mekanisme sekaligus:
1. Audit periodik setiap `--interval` detik terhadap:
   - Tanda tangan `manifest_hmac`
   - Integritas SHA-256 + HMAC-SHA256 setiap file di DATA_DIR
   - Integritas SHA-256 + HMAC-SHA256 setiap salinan di vault BACKUP_DIR
   - Rantai hash & HMAC `audit_chain.jsonl`
2. Pelaporan heartbeat & anomali bertanda tangan HMAC-SHA256 ke dashboard
   (`X-RG-Timestamp`, `X-RG-Nonce`, `X-RG-Signature` + anti-replay).

Penggunaan:
    python agent/poller.py                       # daemon polling kontinu
    python agent/poller.py --check-once          # satu kali audit (exit 0/1)
    python agent/poller.py --interval 2 --server http://127.0.0.1:5000
"""
from __future__ import annotations

import argparse
import json
import logging
import signal
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests

from agent import responder
from shared import config, security

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("ransomguard.poller")

_stop = False


def _handle_signal(signum, frame) -> None:
    global _stop
    log.info("Sinyal %s diterima — poller berhenti dengan aman.", signum)
    _stop = True


def _post_signed(server_url: str, path: str, payload: dict) -> bool:
    url = server_url.rstrip("/") + path
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = security.sign_request_headers("POST", path, body)
    headers["Content-Type"] = "application/json"
    try:
        resp = requests.post(url, data=body, headers=headers, timeout=5)
        if resp.ok:
            return True
        log.warning("Dashboard menolak %s (HTTP %s): %s", path, resp.status_code, resp.text[:160])
        return False
    except Exception as exc:
        log.debug("Dashboard belum dapat dihubungi (%s): %s", path, exc)
        return False


def run_audit_cycle(server_url: str, hostname: str, mode: str, last_issue_sig: str) -> tuple[dict, str]:
    audit = responder.verify_integrity_full()
    heartbeat = {
        "host": hostname,
        "mode": mode,
        "manifest_valid": audit["manifest_valid"],
        "audit_chain_valid": audit["audit_chain_valid"],
        "data_percent": audit["data_percent"],
        "backup_percent": audit["backup_percent"],
        "total_files": audit["total"],
        "issue_count": len(audit["issues"]),
        "key_fingerprint": audit["key_fingerprint"],
    }
    _post_signed(server_url, "/api/agent/heartbeat", heartbeat)

    # Laporkan hanya ketika signature daftar masalah berubah (anti-spam log)
    issue_sig = security.sha256_bytes(
        json.dumps(
            {
                "m": audit["manifest_valid"],
                "a": audit["audit_chain_valid"],
                "i": audit["issues"],
            },
            sort_keys=True,
        ).encode("utf-8")
    )

    has_problem = (not audit["manifest_valid"]) or (not audit["audit_chain_valid"]) or bool(audit["issues"])
    if has_problem and issue_sig != last_issue_sig:
        summary_parts = []
        if not audit["manifest_valid"]:
            summary_parts.append(f"Manifest HMAC INVALID ({audit['manifest_reason']})")
        if not audit["audit_chain_valid"]:
            summary_parts.append(f"Audit Chain INVALID ({audit['audit_reason']})")
        if audit["issues"]:
            sample = ", ".join(f"[{x['zone']}] {x['file']}" for x in audit["issues"][:3])
            summary_parts.append(f"{len(audit['issues'])} temuan: {sample}")
        msg = "Poller mendeteksi anomali integritas: " + " | ".join(summary_parts)
        log.warning(msg)
        _post_signed(
            server_url,
            "/api/agent/event",
            {
                "kind": "deteksi",
                "message": msg,
                "host": hostname,
                "issues": audit["issues"][:10],
            },
        )
    elif not has_problem and last_issue_sig and last_issue_sig != "CLEAN":
        log.info("Poller mengonfirmasi seluruh zona kembali utuh (100%% SHA-256 + HMAC-SHA256).")
        _post_signed(
            server_url,
            "/api/agent/event",
            {
                "kind": "verifikasi",
                "message": f"Poller ({hostname}): seluruh {audit['total']} berkas & vault backup kembali utuh (100% SHA-256 + HMAC-SHA256).",
                "host": hostname,
            },
        )
    new_sig = "CLEAN" if not has_problem else issue_sig
    return audit, new_sig


def main() -> None:
    parser = argparse.ArgumentParser(description="RansomGuard Linux Server Poller (SHA-256 + HMAC-SHA256)")
    parser.add_argument("--server", default=config.POLLER_SERVER_URL, help="URL dashboard pusat.")
    parser.add_argument("--interval", type=float, default=config.POLLER_INTERVAL_SECONDS, help="Interval polling (detik).")
    parser.add_argument("--mode", default="polling", help="Label mode poller (default: polling).")
    parser.add_argument("--check-once", action="store_true", help="Jalankan satu kali audit lalu keluar.")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    hostname = socket.gethostname()
    config.ensure_zones()

    if args.check_once:
        audit, _ = run_audit_cycle(args.server, hostname, args.mode, "")
        print(json.dumps(audit, indent=2, ensure_ascii=False))
        ok = (
            audit["manifest_valid"]
            and audit["audit_chain_valid"]
            and audit["total"] > 0
            and audit["data_percent"] == 100.0
            and audit["backup_percent"] == 100.0
        )
        sys.exit(0 if ok else 1)

    log.info(
        "Poller aktif (host=%s, interval=%.1fs, server=%s, DATA=%s, BACKUP=%s)",
        hostname,
        args.interval,
        args.server,
        config.DATA_DIR,
        config.BACKUP_DIR,
    )

    last_sig = ""
    while not _stop:
        try:
            _, last_sig = run_audit_cycle(args.server, hostname, args.mode, last_sig)
        except Exception as exc:
            log.exception("Siklus polling gagal: %s", exc)
        # Sleep pendek agar responsif terhadap SIGTERM
        end = time.time() + max(0.5, args.interval)
        while not _stop and time.time() < end:
            time.sleep(0.2)


if __name__ == "__main__":
    main()
