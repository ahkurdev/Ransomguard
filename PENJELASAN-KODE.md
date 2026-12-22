# Penjelasan Kode RansomGuard (Arsitektur Terbaru)

Panduan belajar per modul untuk persiapan bedah kode & presentasi Kelompok 1.

## 1. `shared/config.py` — Konfigurasi 4-Zona Terpisah
- Mendefinisikan `APP_DIR`, `DATA_DIR`, `UPLOAD_DIR`, `BACKUP_DIR`, `DB_BACKUP_DIR`, `STATE_DIR`, dan `SECRET_DIR`.
- `validate_isolation()` menolak keras konfigurasi apabila folder backup, state, atau secret berada di dalam atau tumpang tindih dengan `DATA_DIR` / `APP_DIR`.
- `RISKY_EXTENSIONS` menandai file executable/skrip yang diunggah agar operator melihat badge peringatan `RISIKO`.
- `CANARY_CONTENT` dapat disesuaikan lewat env `RANSOMGUARD_CANARY_TEXT`.

## 2. `shared/db.py` — Layer Database SQLite (WAL, Schema v2)
- Menyimpan seluruh state di `STATE_DIR/ransomguard.db` (`0600`).
- Tabel: `meta`, `users`, `login_attempts`, `sessions`, `nodes`, `folders`, `files`, `file_versions`, `audit_logs`, `system_state`, `nonces`.
- `snapshot_db()` membuat backup konsisten SQLite ke `BACKUP_DIR/_db_snapshots/` dengan rotasi otomatis.

## 3. `shared/security.py` — Kriptografi SHA-256, HMAC-SHA256 & Enkripsi Vault
- `get_hmac_key()`, `get_backup_key()`, dan `get_flask_secret()` menyimpan kunci di `SECRET_DIR` (`0600`).
- `encrypt_backup_bytes()` / `read_backup_bytes()` mengenkripsi & mendekripsi salinan vault memakai `Fernet` dengan header magic `RGE1:`.
- `build_file_record()` & `verify_file_record()` memvalidasi `record_hmac`, ukuran, `SHA-256`, dan `file_hmac`.
- `append_audit()` & `verify_audit_chain()` membentuk ledger audit berantai tamper-evident.
- `sign_request_headers()` & `verify_request_signature()` melindungi komunikasi API poller terhadap pemalsuan maupun replay attack.

## 4. `shared/auth.py` — Login, RBAC, Persistent Lockout, Sesi & 2FA TOTP
- Password di-hash menggunakan `scrypt` (`werkzeug.security`).
- Kegagalan login dicatat permanen di tabel SQLite `login_attempts`.
- Sesi dicatat di tabel `sessions` sehingga admin bisa mencabut sesi aktif (*revoke*).
- TOTP 2FA (RFC 6238) diimplementasikan murni memakai stdlib (`hmac`, `hashlib`, `base64`, `struct`).

## 5. `agent/watcher.py`, `agent/detector.py`, `agent/responder.py`
- `watcher.py` memantau `DATA_DIR` (`inotify` atau `PollingObserver`), mengabaikan file upload sah yang sudah cocok hash/HMAC-nya di SQLite.
- `detector.py` membunyikan alarm bila canary tersentuh atau laju perubahan >5 file / 2 detik.
- `responder.py` mencari & menghentikan PID pelaku, menghapus `.locked` & catatan tebusan, lalu memulihkan & mendekripsi seluruh berkas dari `BACKUP_DIR` dan memverifikasi ulang `SHA-256 + HMAC-SHA256`.

## 6. `agent/poller.py` — Multi-Node Linux Server Poller
- Mengaudit `manifest_hmac`, `DATA_DIR`, `BACKUP_DIR`, dan `audit_logs` secara berkala.
- Mengirim heartbeat bertanda tangan HMAC-SHA256 dengan `node_id` unik ke `/api/agent/heartbeat`.
- Mendukung `--auto-restore` untuk pemulihan darurat otomatis jika watcher mati.

## 7. `agent/notifier.py` — Notifikasi Multi-Kanal
- Mendukung Telegram Bot API, Webhook (Discord/Slack), dan Email SMTP.

## 8. `dashboard/app.py` & `dashboard/templates/`
- `login.html`: login split-panel dengan dukungan input kode 2FA TOTP opsional.
- `index.html`: SOC Command Console offline (tanpa CDN) dengan tab Ringkasan, Brankas File (folder virtual, versioning, badge risiko, badge `ENC`, progress bar XHR), 4-Zona Isolasi (diagram SVG), Nodes/Poller, Audit & Kripto, Log Audit (filter + ekspor JSON), dan Pengaturan (RBAC, ganti password, 2FA, sesi aktif, snapshot DB).
- Produksi Linux memakai `gunicorn` + reverse proxy Nginx HTTPS (`deploy/`).
