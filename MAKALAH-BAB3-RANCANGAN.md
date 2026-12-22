# BAB III — RANCANGAN PROJECT

*(Draf siap adaptasi untuk makalah UAS Teori Kelompok 1. Sesuaikan
penomoran gambar/tabel dan gaya bahasa dengan format kampus.)*

## 3.1 Arsitektur Sistem

Sistem yang dibangun Kelompok 1 adalah **RansomGuard: Honeypot Canary &
Auto-Recovery System**, sebuah sistem pertahanan endpoint terhadap
ransomware dengan kategori *Defensive Endpoint & Backup Recovery*.
Sistem dirancang dengan model **Purple Team Capstone (Build – Simulate –
Defend)** yang terdiri atas tiga komponen yang saling terhubung:

1. **Modul Simulasi Serangan (Red Team Simulator)** — program yang
   meniru perilaku ransomware dengan mengenkripsi berkas secara massal
   menggunakan algoritma AES (Fernet), mengganti ekstensi berkas
   menjadi `.locked`, serta meninggalkan catatan tebusan.
2. **Modul Deteksi dan Pertahanan (Blue Team Engine)** — agen pemantau
   yang menanam berkas umpan (*canary files*), mendeteksi perubahan
   mencurigakan secara *real-time*, menghentikan proses pelaku, dan
   memulihkan berkas dari cadangan tersembunyi.
3. **Antarmuka dan Output Bukti (Dashboard/Report)** — dashboard web
   yang menampilkan status keamanan (AMAN, SERANGAN TERDETEKSI,
   TERPULIHKAN), log kejadian, serta hasil verifikasi integritas.

Ketiga komponen berkomunikasi melalui berkas status bersama
(`shared/state.json`) yang ditulis oleh agen dan dibaca oleh dashboard
secara berkala. Pemisahan ini memungkinkan agen dan dashboard berjalan
sebagai proses yang berbeda tanpa saling mengganggu.

Gambar 3.1 Arsitektur RansomGuard
*(diagram Mermaid tersedia di README.md repositori; ekspor sebagai
gambar untuk makalah)*

## 3.2 Alur Rancangan Simulasi

Simulasi dirancang dalam lima fase yang berurutan:

**Fase 0 — Persiapan (Before).** Folder target disiapkan berisi berkas
dummy (dokumen teks dan gambar). Agen menyalin seluruh berkas ke folder
cadangan `.backup/` dengan izin *read-only* (immutable backup) dan
mencatat nilai hash SHA-256 setiap berkas sebagai acuan integritas.
Selanjutnya agen menanam tiga berkas canary pada folder target dan
memulai pemantauan dengan status AMAN.

**Fase 1 — Serangan.** Simulator ransomware dijalankan dan mulai
mengenkripsi berkas satu per satu secara berurutan, termasuk berkas
canary yang ditanam pada posisi awal penelusuran folder.

**Fase 2 — Deteksi.** Agen menangkap kejadian perubahan berkas secara
*real-time* melalui pustaka watchdog. Alarm dipicu oleh dua lapis
sinyal: (a) berkas canary berubah, dan (b) laju perubahan berkas
melewati ambang lima berkas dalam dua detik. Status sistem berubah
menjadi SERANGAN TERDETEKSI dan kejadian dicatat ke log beserta waktu,
nama berkas pemicu, dan latensi deteksi.

**Fase 3 — Respons dan Pemulihan (After).** Agen mengidentifikasi
proses pelaku melalui atribusi berlapis (berkas terbuka pada folder
target, proses baru setelah agen berjalan, dan referensi path proyek
pada baris perintah), kemudian menghentikan proses tersebut. Setelah
folder terkonfirmasi tenang, berkas terenkripsi dan catatan tebusan
dibersihkan, lalu seluruh berkas dipulihkan dari cadangan `.backup/`.
Status sistem berubah menjadi TERPULIHKAN dan notifikasi dikirimkan
ke log/Telegram.

**Fase 4 — Verifikasi.** Integritas berkas hasil pemulihan diverifikasi
dengan membandingkan hash SHA-256 terhadap hash awal. Skenario Before
dan After dibandingkan: tanpa agen seluruh berkas terenkripsi,
sedangkan dengan agen serangan berhenti pada berkas pertama dan
seluruh berkas pulih utuh.

## 3.3 Teknologi yang Digunakan

| Lapisan | Teknologi | Fungsi |
|---|---|---|
| Bahasa pemrograman | Python 3.11+ | Bahasa utama seluruh komponen |
| Pemantauan berkas | watchdog | Deteksi kejadian berkas secara real-time |
| Identifikasi proses | psutil | Atribusi dan penghentian PID pelaku |
| Enkripsi simulator | cryptography (Fernet/AES) | Enkripsi massal pada simulasi serangan |
| Integritas data | hashlib (SHA-256) | Verifikasi keutuhan berkas hasil pemulihan |
| Backend dashboard | Flask | Penyajian halaman dan API status |
| Frontend dashboard | HTML, CSS, JavaScript | Lampu status dan log kejadian real-time |
| Notifikasi | Telegram Bot API (opsional) | Peringatan serangan |
| Lingkungan eksekusi | WSL Debian / Windows lokal | Lingkungan terisolasi sesuai etika pengujian |
| Version control | Git dan GitHub | Kolaborasi dan riwayat kontribusi anggota |

## 3.4 Pembagian Peran

Sesuai ketentuan proyek, lima peran wajib dibagikan kepada lima anggota
kelompok sebagai berikut:

| No | Peran | Anggota | Tanggung Jawab |
|---|---|---|---|
| 1 | Project Lead & Security Architect | *(isi nama)* | Arsitektur sistem, integrasi komponen, koordinasi |
| 2 | Core Engine Developer (Blue Team) | *(isi nama)* | Agen pemantau, detektor, responder (`agent/`) |
| 3 | Attack Simulator & QA Tester (Red Team) | *(isi nama)* | Simulator ransomware dan skenario pengujian (`simulator/`) |
| 4 | Frontend/Dashboard & Alert Developer | *(isi nama)* | Dashboard Flask dan notifikasi (`dashboard/`, `notifier.py`) |
| 5 | Technical Writer & Documentation Lead | *(isi nama)* | Makalah, README, dokumentasi repositori |

## 3.5 Skenario Pengujian

Pengujian dilakukan dengan skenario Before vs After pada lingkungan
lokal terisolasi:

| Skenario | Kondisi | Hasil yang Diharapkan |
|---|---|---|
| Before | Simulator dijalankan tanpa agen | Seluruh berkas dummy terenkripsi, catatan tebusan tertinggal |
| After | Simulator dijalankan dengan agen aktif | Serangan terdeteksi saat canary tersentuh, pelaku dihentikan sebelum seluruh folder terenkripsi, berkas pulih 100% |
| Uji heuristik | Perubahan berkas cepat tanpa canary | Alarm terpicu oleh ambang laju perubahan |

Hasil pengujian aktual dibahas pada BAB IV.
