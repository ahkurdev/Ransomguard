# RansomGuard — Sistem Pertahanan Ransomware 4-Zona, Canary Vault & Auto-Recovery

[English](README.md) · [Bahasa Indonesia](README.id.md)

RansomGuard adalah sistem pertahanan ransomware berbasis **Purple Team (Build – Simulate – Defend)** untuk lingkungan lokal, WSL Ubuntu, maupun server Linux produksi. Sistem ini memisahkan kode aplikasi, file upload pengguna, cadangan read-only, serta database SQLite dan kunci kriptografi ke dalam **4 zona terpisah**, dilengkapi verifikasi **SHA-256 + HMAC-SHA256**, halaman login aman, upload semua jenis file, pemantau real-time, serta **Linux Server Poller** siap `systemd`.

> **Catatan Etika & Keamanan:** Simulator serangan (`simulator/simulasi_ransom.py`) memiliki *path guard* ketat yang menguncinya **hanya** ke zona `DATA_DIR`. Simulator menolak keras menyentuh `BACKUP_DIR`, `STATE_DIR`, `SECRET_DIR`, maupun `APP_DIR`. Jalankan seluruh pengujian hanya di lingkungan lokal/lab terisolasi.

---

## Fitur Utama

- **Isolasi 4-Zona Terpisah** — Kode sistem (`APP_DIR`), file data/upload (`DATA_DIR`), vault backup read-only (`BACKUP_DIR`), serta database SQLite & kunci rahasia (`STATE_DIR` / `SECRET_DIR`) **tidak pernah** berada dalam satu folder yang sama.
- **Database SQLite (WAL) Tamper-Evident** — Seluruh akun user, manifest file, rantai audit log, status runtime, dan nonce anti-replay tersimpan di `STATE_DIR/ransomguard.db` (izin `0600`).
- **Keamanan Ketat SHA-256 + HMAC-SHA256** — Setiap berkas (dummy, canary, maupun upload) memiliki digest `SHA-256`, tanda tangan `file_hmac`, dan `record_hmac`; seluruh manifest ditandatangani `manifest_hmac`. Setiap baris audit saling bertaut (`prev_hash` → `entry_sha256` → `entry_hmac`).
- **Halaman Login Aman** — Hashing password `scrypt` (fallback `pbkdf2:sha256:600000`), proteksi brute-force (5 kali gagal → blokir 5 menit), CSRF token HMAC-SHA256, session cookie `HttpOnly` + `SameSite=Lax`, dan security headers ketat (tanpa CDN eksternal).
- **Sistem Upload Universal (Semua Jenis File)** — Mendukung gambar, dokumen, PDF, arsip ZIP/RAR, video, kode, hingga biner apa pun. Dilengkapi drag-and-drop, progress bar XHR, sanitasi nama file anti path-traversal, penyimpanan berbasis UUID, backup otomatis read-only (`0444`) ke `BACKUP_DIR`, preview gambar aman (tanpa SVG/HTML inline), dan download terverifikasi integritasnya.
- **Watcher Real-Time + Linux Server Poller** — Mendukung `inotify` maupun `PollingObserver`, ditambah daemon `agent/poller.py` untuk server Linux yang mengirim heartbeat & laporan anomali bertanda tangan HMAC-SHA256 (dengan TTL timestamp + cache nonce anti-replay). Siap dipasang via `systemd`.
- **File Jebakan Canary** — Empat file jebakan (`!_canary_*`) ditanam di `DATA_DIR`, `dokumen/`, dan `uploads/`. Sentuhan pertama langsung memicu deteksi, menghentikan PID pelaku, memulihkan seluruh berkas (termasuk file upload user) dari `BACKUP_DIR`, dan memverifikasi ulang SHA-256 + HMAC-SHA256.
- **Antarmuka Modern SOC Command Console** — Dashboard gelap 100% lokal/offline dengan sidebar navigasi, indikator radar status, KPI grid, mode tampilan file Tabel/Grid, salin hash sekali klik, modal detail file, diagram arsitektur 4-zona SVG, filter & pencarian log, serta ekspor JSON.

---

## Arsitektur 4-Zona Terpisah

```mermaid
flowchart LR
    subgraph Z1["Zona 1: APP_DIR (Kode Sistem)"]
        DASH["dashboard/app.py<br/>Login + Upload + API"]
        WATCH["agent/watcher.py<br/>Pemantau Real-Time"]
        POLL["agent/poller.py<br/>Linux Integrity Poller"]
        SIM["simulator/simulasi_ransom.py<br/>Simulator (Terkunci ke DATA_DIR)"]
    end
    subgraph Z2["Zona 2: DATA_DIR (Data & Upload)"]
        UP["uploads/ (semua jenis file)"]
        DUM["dokumen & gambar dummy"]
        CAN["4x file jebakan (! _canary_*)"]
    end
    subgraph Z3["Zona 3: BACKUP_DIR (Vault Read-Only)"]
        BAK["Salinan terkunci (chmod 0444)"]
    end
    subgraph Z4["Zona 4: STATE_DIR & SECRET_DIR (0700)"]
        DB["ransomguard.db (SQLite WAL, 0600)<br/>users · files · audit_logs · nonces"]
        KEY["hmac.key & flask.key (0600)"]
    end

    SIM -->|menyerang| Z2
    WATCH -->|memantau| Z2
    WATCH -->|memulihkan dari| Z3
    DASH -->|simpan + backup| Z2
    DASH -->|salinan RO| Z3
    DASH <-->|SQLite + HMAC| Z4
    POLL -->|audit| Z2
    POLL -->|audit| Z3
    POLL -->|POST bertanda tangan HMAC| DASH
```

| Zona | Default WSL / User Biasa | Server Linux (`install_linux.sh`) | Izin |
|---|---|---|---|
| `APP_DIR` | `~/ransomguard` | `/opt/ransomguard` | Terpisah dari data |
| `DATA_DIR` | `~/ransomguard-zones/files` | `/srv/ransomguard/files` | `0750` |
| `BACKUP_DIR` | `~/ransomguard-zones/vault-backup` | `/var/backups/ransomguard` | `0750`, file `0444` |
| `STATE_DIR` | `~/ransomguard-zones/system-state` | `/var/lib/ransomguard/state` | `0700`, DB `0600` |
| `SECRET_DIR` | `~/ransomguard-zones/secrets` | `/etc/ransomguard` | `0700`, kunci `0600` |

---

## Cara Instalasi & Menjalankan

### 1. Pasang Dependensi

Prasyarat: Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Siapkan 4 Zona, Database SQLite, Kunci HMAC & Akun Admin

```bash
python setup_target.py
```

Kredensial admin awal ditampilkan sekali di terminal dan disimpan aman di `SECRET_DIR/initial_admin.txt` (izin `0600`). Segera ubah password:

```bash
python -m shared.auth set-password admin 'PasswordBaruKuat!2026'
```

### 3. Jalankan Layanan

```bash
# Terminal 1 — Dashboard Web (http://127.0.0.1:5000)
python dashboard/app.py

# Terminal 2 — Agen Pemantau (--mode auto|inotify|polling)
python agent/watcher.py

# Terminal 3 — Linux Server Integrity Poller
python agent/poller.py --server http://127.0.0.1:5000 --interval 2.0

# Opsional Terminal 4 — Simulator Serangan (terkunci ke DATA_DIR)
python simulator/simulasi_ransom.py
```

### 4. Audit Keamanan Mandiri

```bash
python verify.py
```

Memeriksa isolasi zona, statistik SQLite WAL, tanda tangan `manifest_hmac`, integritas `SHA-256 + HMAC-SHA256` seluruh file di `DATA_DIR` dan `BACKUP_DIR`, serta keutuhan rantai `audit_logs`.

---

## Pemasangan di Server Linux (`systemd`)

Gunakan installer otomatis untuk Ubuntu/Debian/RHEL agar seluruh layanan (`dashboard`, `watcher`, dan `poller`) berjalan sebagai service terisolasi dengan user sistem `ransomguard`:

```bash
sudo bash deploy/install_linux.sh
```

Konfigurasi environment dapat disesuaikan di `/etc/ransomguard/ransomguard.env` (contoh: [deploy/ransomguard.env.example](deploy/ransomguard.env.example)):

- `RANSOMGUARD_DATA_DIR`, `RANSOMGUARD_BACKUP_DIR`, `RANSOMGUARD_STATE_DIR`, `RANSOMGUARD_SECRET_DIR`
- `RANSOMGUARD_SERVER_URL`, `RANSOMGUARD_POLLER_INTERVAL`
- `RANSOMGUARD_MAX_UPLOAD_MB` (bawaan `50`)
- `RANSOMGUARD_COOKIE_SECURE=1` (aktifkan saat menggunakan HTTPS/TLS)
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (opsional untuk peringatan Telegram)

---

## Ringkasan Keamanan API

| Endpoint | Metode | Autentikasi | Fungsi |
|---|---|---|---|
| `/login` | GET, POST | CSRF HMAC | Login operator (`scrypt` + lockout) |
| `/logout` | POST | Sesi + CSRF | Hapus sesi & catat audit log |
| `/api/state` | GET | Sesi | Status live, zona, statistik SQLite, log |
| `/api/upload` | POST | Sesi + CSRF | Upload universal → vault RO → manifest SQLite |
| `/api/files` | GET | Sesi | Daftar upload + status SHA-256/HMAC |
| `/api/files/<id>/download` | GET | Sesi | Unduh terverifikasi (`attachment`, `nosniff`) |
| `/api/files/<id>/preview` | GET | Sesi | Preview gambar aman (tanpa SVG/HTML) |
| `/api/files/<id>` | DELETE | Sesi + CSRF | Hapus dari `DATA_DIR`, `BACKUP_DIR`, & SQLite |
| `/api/security/verify` | POST | Sesi + CSRF | Audit penuh SHA-256 + HMAC + rantai audit |
| `/api/command` | POST | Sesi + CSRF | Kirim perintah `attack` / `respond` / `reset` |
| `/api/agent/heartbeat` | POST | **HMAC-SHA256 + Nonce** | Heartbeat Linux poller |
| `/api/agent/event` | POST | **HMAC-SHA256 + Nonce** | Laporan anomali Linux poller |

---

## Perintah Cepat WSL (`protect`)

Di lingkungan WSL Ubuntu yang sudah dikonfigurasi, cukup panggil satu perintah:

```bash
protect
```

Sub-perintah yang tersedia: `protect status`, `protect creds`, `protect audit`, `protect zones`, `protect logs`, `protect sync`, `protect stop`, `protect attack`.

---

## Struktur Proyek

```
ransomguard/
├── agent/
│   ├── watcher.py          # Pemantau real-time (inotify / polling)
│   ├── poller.py           # Poller integritas server Linux
│   ├── detector.py         # Logika deteksi canary & laju perubahan
│   ├── responder.py        # Atribusi PID, kill, pemulihan vault RO & audit
│   └── notifier.py         # Notifikasi Telegram (opsional)
├── dashboard/
│   ├── app.py              # Flask API (login, CSRF, HMAC, upload)
│   └── templates/
│       ├── login.html      # Halaman login split-panel modern
│       └── index.html      # Antarmuka SOC command console
├── deploy/
│   ├── install_linux.sh    # Installer otomatis server Linux (systemd)
│   ├── ransomguard-dashboard.service
│   ├── ransomguard-watcher.service
│   ├── ransomguard-poller.service
│   └── ransomguard.env.example
├── shared/
│   ├── config.py           # Konfigurasi 4-zona terpisah
│   ├── db.py               # Database SQLite WAL
│   ├── security.py         # SHA-256, HMAC-SHA256, rantai audit, anti-replay
│   ├── auth.py             # Autentikasi scrypt & proteksi brute-force
│   └── state.py            # Status runtime & log berbasis SQLite
├── simulator/
│   └── simulasi_ransom.py  # Simulator Fernet aman (terkunci ke DATA_DIR)
├── setup_target.py         # Inisialisasi zona & file jebakan canary
├── verify.py               # Audit kriptografis mandiri
├── requirements.txt
├── README.md               # Dokumentasi Bahasa Inggris
└── README.id.md            # Dokumentasi Bahasa Indonesia
```

---

## Hasil Pengujian

Seluruh 12 skenario keamanan & end-to-end lulus pada WSL Ubuntu (Python 3.14, SQLite WAL):

- Akses tanpa login ke `/` dan `/api/state` ditolak (`302` / `401`)
- Request poller tanpa HMAC valid maupun replay attack ditolak (`401`)
- Login, validasi CSRF (`403` tanpa token), dan security headers terverifikasi
- Upload universal (teks + PNG dengan sanitasi path traversal) tersimpan & dibackup read-only tanpa false positive
- Serangan simulasi dihentikan otomatis setelah 1 berkas jebakan terenkripsi; **100%** berkas dummy, canary, dan upload pulih utuh
- Modifikasi 1-byte terdeteksi seketika di `DATA_DIR` sementara vault `BACKUP_DIR` tetap 100% utuh
- *Path guard* simulator menolak keras akses ke `BACKUP_DIR`
