"""verify.py — Verifikasi menyeluruh SHA-256 + HMAC-SHA256 & Audit Chain.

Memeriksa:
1. Isolasi 4 zona (APP_DIR, DATA_DIR, BACKUP_DIR, STATE_DIR, SECRET_DIR)
2. Tanda tangan HMAC-SHA256 manifest.json
3. SHA-256 & HMAC-SHA256 seluruh berkas di DATA_DIR
4. SHA-256 & HMAC-SHA256 seluruh salinan di vault BACKUP_DIR
5. Rantai hash & HMAC pada audit_chain.jsonl

Jalankan:  python verify.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent.responder import verify_integrity_full
from shared import config, db


def main() -> None:
    try:
        config.validate_isolation()
        iso_ok = True
        iso_msg = "TERISOLASI (AMAN)"
    except RuntimeError as exc:
        iso_ok = False
        iso_msg = str(exc)

    res = verify_integrity_full()
    dstats = db.db_stats()
    eng = dstats["engine"]
    print(f"=== Audit Keamanan RansomGuard ({eng} + SHA-256 + HMAC-SHA256) ===")
    print(f"  Isolasi Zona          : {iso_msg}")
    print(f"  DATA_DIR              : {config.DATA_DIR}")
    print(f"  BACKUP_DIR (Vault RO) : {config.BACKUP_DIR}")
    print(f"  STATE_DIR             : {config.STATE_DIR}")
    print(f"  Database ({eng}) : {dstats['path']} ({dstats['size_bytes']} B, {dstats['journal_mode']})")
    print(f"  Baris DB              : users={dstats['users']}, files={dstats['files']}, audits={dstats['audit_logs']}, nodes={dstats['nodes']}, snapshots={dstats['snapshots']}")
    print(f"  HMAC Key Fingerprint  : {res['key_fingerprint']}")
    print(f"  Backup Key FP         : {res['backup_key_fingerprint']}")
    print(f"  Vault Backup Enkripsi : {res['backup_encrypted_count']}/{res['total']} ({'ENCRYPTED' if res['backup_encrypted'] else 'MIXED/PLAIN'})")
    print(f"  Manifest HMAC         : {'VALID' if res['manifest_valid'] else 'INVALID — ' + res['manifest_reason']}")
    print(f"  Integritas DATA_DIR   : {res['data_ok']}/{res['total']} ({res['data_percent']:.1f}%)")
    print(f"  Integritas BACKUP_DIR : {res['backup_ok']}/{res['total']} ({res['backup_percent']:.1f}%)")
    print(f"  Audit Chain           : {'VALID' if res['audit_chain_valid'] else 'INVALID'} ({res['audit_reason']})")

    if res["issues"]:
        print("\nTemuan Integritas:")
        for iss in res["issues"]:
            print(f"  - [{iss['zone']}] {iss['file']}: {iss['reason']}")

    all_ok = (
        iso_ok
        and res["manifest_valid"]
        and res["audit_chain_valid"]
        and res["total"] > 0
        and res["data_percent"] == 100.0
        and res["backup_percent"] == 100.0
    )
    if all_ok:
        print("\nHASIL: SELURUH ZONA, BERKAS, BACKUP, HMAC & AUDIT CHAIN UTUH (100%).")
        sys.exit(0)
    else:
        print("\nHASIL: PERLU PERHATIAN — periksa temuan di atas.")
        sys.exit(1)


if __name__ == "__main__":
    main()
