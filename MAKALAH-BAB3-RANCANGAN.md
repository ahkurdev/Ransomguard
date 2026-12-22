# BAB III — Rancangan Sistem RansomGuard (Versi Terbaru: 4-Zona, SQLite WAL, Encrypted Vault)

Dokumen ini merangkum arsitektur final sistem pertahanan ransomware **RansomGuard** untuk keperluan makalah dan presentasi UAS Praktikum Cyber Security (TIF26413) — Kelompok 1, IIB Darmajaya.

## 1. Prinsip Desain: Isolasi 4-Zona Terpisah

Untuk mencegah ransomware mengenkripsi cadangan, memanipulasi log audit, atau menyentuh kode aplikasi, RansomGuard membagi ekosistem ke dalam **empat zona fisik yang terpisah** (`shared/config.py`):

| Zona | Peran | WSL Default | Server Linux (`systemd`) | Izin |
|---|---|---|---|---|
| `APP_DIR` | Kode program (Dashboard, Watcher, Poller, Simulator) | `~/ransomguard` | `/opt/ransomguard` | Terpisah dari data |
| `DATA_DIR` | Berkas terpantau, `uploads/`, dan 4 file jebakan canary | `~/ransomguard-zones/files` | `/srv/ransomguard/files` | `0750` |
| `BACKUP_DIR` | Vault cadangan **terenkripsi Fernet (`RGE1:`)** & snapshot DB | `~/ransomguard-zones/vault-backup` | `/var/backups/ransomguard` | `0750`, file `0444` |
| `STATE_DIR` / `SECRET_DIR` | Database SQLite WAL (`ransomguard.db`) & kunci 256-bit | `~/ransomguard-zones/{system-state,secrets}` | `/var/lib/ransomguard/state`, `/etc/ransomguard` | `0700`, file `0600` |

## 2. Mekanisme Keamanan Berlapis

1. **Kriptografi & Integritas (`shared/security.py`)**:
   - Tiga kunci terpisah (`0600`): `hmac.key`, `backup.key`, dan `flask.key`.
   - Setiap file (dummy, canary, upload) dihitung `SHA-256`, `file_hmac` (HMAC-SHA256), dan `record_hmac`; seluruh tabel `files` ditandatangani `manifest_hmac`.
   - Vault cadangan dienkripsi at-rest dengan **Fernet (AES-128-CBC + HMAC-SHA256)** sehingga isi backup tidak tersimpan sebagai plaintext.
   - Rantai audit `audit_logs` berantai (`prev_hash` → `entry_sha256` → `entry_hmac`).
2. **Autentikasi, RBAC, & 2FA (`shared/auth.py`)**:
   - Hashing password `scrypt` (fallback `pbkdf2:sha256:600000`).
   - Lockout brute-force persisten di SQLite (`login_attempts`: 5 gagal → blokir 5 menit).
   - Manajemen sesi (`sessions`) dengan pencabutan (*revoke*) real-time.
   - Role `admin` (akses penuh) dan `viewer` (read-only).
   - Dukungan **2FA TOTP (RFC 6238)** opsional per akun.
   - Proteksi CSRF berbasis HMAC-SHA256 & security headers ketat (`CSP`, `nosniff`, `DENY`, `no-referrer`).
3. **Deteksi, Atribusi PID & Pemulihan (`agent/`)**:
   - **Sinyal 1**: 4 file jebakan canary (`!_canary_*`) ditanam di root `DATA_DIR`, `dokumen/`, dan `uploads/`.
   - **Sinyal 2**: Heuristik laju perubahan (`>5` berkas dalam `2` detik).
   - **Atribusi PID berlapis**: kombinasi berkas terbuka (`open_files`), proses baru di luar baseline, dan referensi path.
   - **Linux Server Poller (`agent/poller.py`)**: audit berkala multi-node dengan autentikasi HTTP bertanda tangan HMAC-SHA256 + anti-replay (`nonces` SQLite) dan opsi `--auto-restore`.
4. **Database SQLite WAL (`shared/db.py`)**:
   - Mode `WAL`, `synchronous=FULL`, `busy_timeout=5000`, izin `0600`.
   - Snapshot konsisten otomatis ke `BACKUP_DIR/_db_snapshots/`.
5. **Notifikasi Multi-Kanal (`agent/notifier.py`)**:
   - Telegram Bot API, Webhook (Discord/Slack), dan Email SMTP.
