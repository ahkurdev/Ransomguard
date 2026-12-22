"""agent/poller.py — Multi-Node Linux Server Poller (SHA-256 + HMAC-SHA256 + Auto-Restore).

Fitur:
1. Audit berkala `manifest_hmac`, `DATA_DIR`, `BACKUP_DIR` (termasuk dekripsi
   verifikasi vault terenkripsi Fernet), dan rantai `audit_logs` SQLite.
2. Melaporkan heartbeat bertanda tangan HMAC-SHA256 ke dashboard dengan
   `node_id` unik sehingga banyak server Linux tampil terpisah di UI.
3. Opsi `--auto-restore`: bila watcher mati dan ditemukan berkas rusak/terenkripsi,
   poller otomatis memulihkan dari vault backup terenkripsi.
"""
from __future__ import annotations

import argparse
import hashlib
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


def _default_node_id(hostname: str) -> str:
    raw = f"{hostname}|{config.DATA_DIR}".encode("utf-8")
    return f"{hostname[:18]}-{hashlib.sha256(raw).hexdigest()[:8]}"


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


def run_audit_cycle(
    server_url: str,
    hostname: str,
    node_id: str,
    mode: str,
    last_issue_sig: str,
    auto_restore: bool = False,
) -> tuple[dict, str]:
    audit = responder.verify_integrity_full()
    data_issues = [x for x in audit["issues"] if x["zone"] == "DATA"]

    if auto_restore and data_issues and audit["manifest_valid"] and audit["backup_percent"] == 100.0:
        log.warning("AUTO-RESTORE aktif: memulihkan %d anomali di DATA_DIR dari vault terenkripsi…", len(data_issues))
        restored = responder.restore_from_backup()
        audit = responder.verify_integrity_full()
        _post_signed(
            server_url,
            "/api/agent/event",
            {
                "kind": "pemulihan",
                "message": f"Poller ({hostname}) auto-restore: {len(restored)} berkas dipulihkan dari vault terenkripsi.",
                "host": hostname,
                "node_id": node_id,
            },
        )

    heartbeat = {
        "node_id": node_id,
        "host": hostname,
        "mode": mode + ("+auto-restore" if auto_restore else ""),
        "manifest_valid": audit["manifest_valid"],
        "audit_chain_valid": audit["audit_chain_valid"],
        "data_percent": audit["data_percent"],
        "backup_percent": audit["backup_percent"],
        "backup_encrypted": audit["backup_encrypted"],
        "total_files": audit["total"],
        "issue_count": len(audit["issues"]),
        "key_fingerprint": audit["key_fingerprint"],
    }
    _post_signed(server_url, "/api/agent/heartbeat", heartbeat)

    issue_sig = security.sha256_bytes(
        json.dumps(
            {"m": audit["manifest_valid"], "a": audit["audit_chain_valid"], "i": audit["issues"]},
            sort_keys=True,
        ).encode("utf-8")
    )

    has_problem = (not audit["manifest_valid"]) or (not audit["audit_chain_valid"]) or bool(audit["issues"])
    if has_problem and issue_sig != last_issue_sig:
        parts = []
        if not audit["manifest_valid"]:
            parts.append(f"Manifest HMAC INVALID ({audit['manifest_reason']})")
        if not audit["audit_chain_valid"]:
            parts.append(f"Audit Chain INVALID ({audit['audit_reason']})")
        if audit["issues"]:
            sample = ", ".join(f"[{x['zone']}] {x['file']}" for x in audit["issues"][:3])
            parts.append(f"{len(audit['issues'])} temuan: {sample}")
        msg = "Poller mendeteksi anomali integritas: " + " | ".join(parts)
        log.warning(msg)
        _post_signed(
            server_url,
            "/api/agent/event",
            {"kind": "deteksi", "message": msg, "host": hostname, "node_id": node_id, "issues": audit["issues"][:10]},
        )
    elif not has_problem and last_issue_sig and last_issue_sig != "CLEAN":
        _post_signed(
            server_url,
            "/api/agent/event",
            {
                "kind": "verifikasi",
                "message": f"Poller ({hostname}): seluruh {audit['total']} berkas & vault terenkripsi kembali 100% utuh.",
                "host": hostname,
                "node_id": node_id,
            },
        )
    new_sig = "CLEAN" if not has_problem else issue_sig
    return audit, new_sig


def main() -> None:
    parser = argparse.ArgumentParser(description="RansomGuard Linux Server Poller")
    parser.add_argument("--server", default=config.POLLER_SERVER_URL)
    parser.add_argument("--interval", type=float, default=config.POLLER_INTERVAL_SECONDS)
    parser.add_argument("--mode", default="polling")
    parser.add_argument("--node-id", default="")
    parser.add_argument("--auto-restore", action="store_true", help="Pulihkan otomatis bila DATA_DIR rusak & vault utuh.")
    parser.add_argument("--check-once", action="store_true")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    hostname = socket.gethostname()
    node_id = args.node_id.strip() or _default_node_id(hostname)
    config.ensure_zones()

    if args.check_once:
        audit, _ = run_audit_cycle(args.server, hostname, node_id, args.mode, "", auto_restore=args.auto_restore)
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
        "Poller aktif (node=%s, interval=%.1fs, server=%s, auto_restore=%s)",
        node_id,
        args.interval,
        args.server,
        args.auto_restore,
    )

    last_sig = ""
    while not _stop:
        try:
            _, last_sig = run_audit_cycle(args.server, hostname, node_id, args.mode, last_sig, auto_restore=args.auto_restore)
        except Exception as exc:
            log.exception("Siklus polling gagal: %s", exc)
        end = time.time() + max(0.5, args.interval)
        while not _stop and time.time() < end:
            time.sleep(0.2)


if __name__ == "__main__":
    main()
