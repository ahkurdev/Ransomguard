"""setup_target.py — Menyiapkan 4 zona terpisah RansomGuard & file jebakan.

Zona yang disiapkan (semuanya TERPISAH dari folder kode aplikasi):
1. DATA_DIR   : berkas dummy + uploads/ + 4 file jebakan canary ("FUCK YOU")
2. BACKUP_DIR : vault cadangan read-only (0444), DI LUAR DATA_DIR
3. STATE_DIR  : state.json, manifest.json (SHA-256 + HMAC-SHA256), users.json, audit log
4. SECRET_DIR : hmac.key (0600) & flask.key (0600)

Jalankan:
    python setup_target.py                  # reset dummy & canary (file upload tetap aman)
    python setup_target.py --purge-uploads  # reset total termasuk file upload
"""
from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shared import auth, config, security, state

TARGET_DIR = config.DATA_DIR
BACKUP_DIR = config.BACKUP_DIR
UPLOAD_DIR = config.UPLOAD_DIR
CANARY_CONTENT = config.CANARY_CONTENT

DUMMY_TEXTS = {
    "dokumen/laporan-keuangan.txt": "Laporan keuangan dummy untuk simulasi RansomGuard.\n" * 20,
    "dokumen/catatan-rapat.txt": "Catatan rapat dummy — bukan data nyata.\n" * 15,
    "dokumen/data-mahasiswa.csv": "npm,nama\n2311010001,Dummy Satu\n2311010002,Dummy Dua\n",
    "dokumen/presentasi.txt": "Materi presentasi dummy Kelompok 1.\n" * 10,
    "arsip/skripsi-bab1.txt": "Draf bab 1 dummy untuk keperluan demo.\n" * 12,
    "arsip/surat-penting.txt": "Surat dummy — isi tidak penting, hanya umpan simulasi.\n" * 8,
    "foto/deskripsi-foto.txt": "Keterangan foto dummy.\n" * 5,
}

CANARY_REL_PATHS = [
    "!_canary_01_penting.txt",
    "!_canary_02_jangan_diubah.txt",
    "dokumen/!_canary_03_dokumen.txt",
    "uploads/!_canary_04_uploads.txt",
]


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


def _remove_file_if_exists(path: Path) -> None:
    if path.exists():
        _make_writable(path)
        path.unlink()


def make_dummy_images() -> None:
    foto_dir = TARGET_DIR / "foto"
    foto_dir.mkdir(parents=True, exist_ok=True)
    try:
        from PIL import Image, ImageDraw

        for name, color in [("foto-kampus.png", (30, 90, 160)), ("foto-kelas.png", (160, 90, 30))]:
            img = Image.new("RGB", (320, 200), color)
            draw = ImageDraw.Draw(img)
            draw.text((10, 10), f"Dummy {name}", fill=(255, 255, 255))
            img.save(foto_dir / name)
    except ImportError:
        for name in ("foto-kampus.png", "foto-kelas.png"):
            (foto_dir / name).write_bytes(b"\x89PNG\r\n\x1a\n" + b"DUMMY" * 200)


def _clear_dir(path: Path, preserve_uploads: bool = False) -> None:
    if not path.exists():
        return
    for item in list(path.iterdir()):
        if preserve_uploads and item.name == "uploads" and item.is_dir():
            continue
        if item.is_dir():
            for child in item.rglob("*"):
                if child.is_file():
                    _make_writable(child)
            shutil.rmtree(item)
        else:
            _make_writable(item)
            item.unlink()


def main() -> None:
    parser = argparse.ArgumentParser(description="Siapkan zona terpisah & file jebakan RansomGuard.")
    parser.add_argument("--purge-uploads", action="store_true", help="Hapus juga seluruh file upload pengguna.")
    args = parser.parse_args()

    config.ensure_zones()
    # Pastikan kunci HMAC & akun admin tersedia sebelum menandatangani manifest
    security.get_hmac_key()
    security.get_flask_secret()
    admin_user, generated_pass = auth.ensure_default_admin()

    # Simpan record upload yang masih ada bila --purge-uploads tidak dipakai
    preserved_uploads: dict[str, dict] = {}
    if not args.purge_uploads:
        old_manifest, old_valid, _ = security.load_manifest()
        if old_valid:
            for rel, rec in (old_manifest.get("files") or {}).items():
                if rec.get("kind") == "upload":
                    src = TARGET_DIR / rel
                    bak = BACKUP_DIR / rel
                    if bak.exists() or src.exists():
                        preserved_uploads[rel] = rec

    # Bersihkan DATA_DIR dan BACKUP_DIR (uploads tetap disimpan jika tidak di-purge)
    _clear_dir(TARGET_DIR, preserve_uploads=not args.purge_uploads)
    _clear_dir(BACKUP_DIR, preserve_uploads=not args.purge_uploads)

    # Bersihkan sisa .locked / catatan tebusan di uploads bila ada
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    if not args.purge_uploads:
        for locked in UPLOAD_DIR.rglob("*.locked"):
            _remove_file_if_exists(locked)
        _remove_file_if_exists(UPLOAD_DIR / config.RANSOM_NOTE)
        for canary_in_up in UPLOAD_DIR.glob("!_canary_*"):
            _remove_file_if_exists(canary_in_up)

    # 1) Buat berkas dummy
    for rel, content in DUMMY_TEXTS.items():
        path = TARGET_DIR / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    make_dummy_images()

    # 2) Tanam 4 file jebakan (canary) berisi "FUCK YOU"
    for rel in CANARY_REL_PATHS:
        canary = TARGET_DIR / rel
        canary.parent.mkdir(parents=True, exist_ok=True)
        canary.write_text(CANARY_CONTENT, encoding="utf-8")

    # 3) Salin ke vault BACKUP_DIR terpisah (read-only 0444) + bangun manifest SHA-256 & HMAC-SHA256
    records: dict[str, dict] = {}
    canary_set = {r.replace("\\", "/") for r in CANARY_REL_PATHS}

    # Dummy & canary
    for rel in sorted(list(DUMMY_TEXTS.keys()) + ["foto/foto-kampus.png", "foto/foto-kelas.png"] + CANARY_REL_PATHS):
        rel_norm = rel.replace("\\", "/")
        src = TARGET_DIR / rel_norm
        if not src.exists():
            continue
        dst = BACKUP_DIR / rel_norm
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            _make_writable(dst)
        shutil.copy2(src, dst)
        _make_readonly(dst)
        kind = "canary" if rel_norm in canary_set else "dummy"
        mime = "image/png" if rel_norm.endswith(".png") else ("text/csv" if rel_norm.endswith(".csv") else "text/plain")
        records[rel_norm] = security.build_file_record(
            rel_norm,
            src,
            kind=kind,
            original_name=src.name,
            mime_type=mime,
            uploaded_by="system",
        )

    # Pertahankan dan pulihkan upload user yang sah dari vault bila sempat terkunci
    for rel, rec in preserved_uploads.items():
        bak = BACKUP_DIR / rel
        src = TARGET_DIR / rel
        if bak.exists() and not src.exists():
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak, src)
            _make_writable(src)
        if src.exists() and not bak.exists():
            bak.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, bak)
            _make_readonly(bak)
        if src.exists():
            records[rel] = rec

    security.save_manifest(records)

    # 4) Reset status dashboard & catat audit chain
    state.reset_state()
    state.add_event(
        "info",
        f"Setup 4-zona selesai: {len(records)} berkas ({len(CANARY_REL_PATHS)} canary FUCK YOU), "
        f"vault backup terpisah terkunci read-only, manifest SHA-256 + HMAC-SHA256 ditandatangani",
        actor="system",
    )

    dummy_count = sum(1 for r in records.values() if r.get("kind") == "dummy")
    upload_count = sum(1 for r in records.values() if r.get("kind") == "upload")
    print("Setup RansomGuard (4 Zona Terpisah) selesai.")
    print(f"  [1] APP_DIR (Sistem)      : {config.APP_DIR}")
    print(f"  [2] DATA_DIR (Data/Upload): {config.DATA_DIR}")
    print(f"  [3] BACKUP_DIR (Vault RO) : {config.BACKUP_DIR}")
    print(f"  [4] STATE_DIR (Manifest)  : {config.STATE_DIR}")
    print(f"  [5] SECRET_DIR (Kunci)    : {config.SECRET_DIR}")
    print(f"  Berkas dummy              : {dummy_count}")
    print(f"  File jebakan canary       : {len(CANARY_REL_PATHS)}")
    print(f"  File upload dipertahankan : {upload_count}")
    print(f"  HMAC Key Fingerprint      : {security.key_fingerprint()}")
    print(f"  Manifest HMAC             : DITANDATANGANI (SHA-256 + HMAC-SHA256)")
    if generated_pass:
        print(f"  Admin Awal                : {admin_user} / {generated_pass} (juga di {config.INITIAL_ADMIN_FILE})")
    else:
        print(f"  Admin                     : {admin_user} (aktif)")
    print("  Status dashboard          : AMAN")


if __name__ == "__main__":
    main()
