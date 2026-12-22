# Penjelasan Kode RansomGuard — Bahan Bedah Kode Individu

Dokumen ini ditulis agar **setiap anggota Kelompok 1 bisa menjelaskan
kodenya sendiri** saat uji tanya jawab (code walkthrough) yang bernilai
40% dari UAS Praktikum. Baca bagian modulmu sampai paham, lalu baca
bagian "Pertanyaan yang Mungkin Ditanyakan" di akhir. Jangan menghafal
kata per kata — pahami *mengapa* kode itu ditulis begitu.

---

## Gambaran Besar (semua anggota wajib paham ini)

RansomGuard punya tiga komponen yang saling terhubung:

1. **Red Team Simulator** (`simulator/simulasi_ransom.py`) — menyerang.
2. **Blue Team Engine** (`agent/`) — mendeteksi dan menangkis.
3. **Dashboard** (`dashboard/`) — menampilkan bukti.

Keduanya (agen dan dashboard) berkomunikasi lewat satu berkas bersama
`shared/state.json` yang dikelola `shared/state.py`. Agen menulis status
dan log kejadian ke berkas itu; dashboard membacanya setiap detik.
Pemisahan ini membuat agen dan dashboard bisa berjalan sebagai dua
proses terpisah tanpa saling mengunci.

Alur satu serangan penuh:

```
setup_target.py  →  target/ siap (dummy + canary + backup read-only + hash)
watcher.py       →  memantau target/ (status AMAN)
simulasi_ransom  →  mengenkripsi berkas satu per satu
canary tersentuh →  detector memicu alarm (status SERANGAN TERDETEKSI)
responder        →  cari PID pelaku → kill → pulihkan dari .backup/
verify           →  SHA-256 cocok → status TERPULIHKAN
dashboard        →  menampilkan semua tahap di atas secara real-time
```

---

## 1. `setup_target.py` — Persiapan Fase 0

**Tugasnya:** menyiapkan "korban" yang aman sebelum demo.

- Membuat berkas dummy (teks, CSV, PNG kecil) di `target/dokumen/`,
  `target/arsip/`, `target/foto/`.
- Menanam **3 file canary** bernama `!_canary_*.txt`. Tanda seru di awal
  nama membuatnya terurut paling depan saat folder ditelusuri alfabetis,
  sehingga ransomware yang mengenkripsi berurutan menyentuhnya lebih dulu.
- Menyalin semua berkas ke `target/.backup/` lalu mengubah izinnya
  menjadi **read-only** (`chmod 444`). Inilah "immutable backup":
  simulator tidak bisa menimpanya sekalipun ia menemukan foldernya.
- Menghitung **SHA-256** tiap berkas asli dan menyimpannya ke
  `shared/hashes.json` — ini acuan untuk membuktikan pemulihan utuh.
- Mereset status dashboard ke AMAN.

**Kalimat kunci untuk walkthrough:** "Backup kami read-only dan hash-nya
dicatat sebelum serangan, jadi pemulihan bisa dibuktikan utuh, bukan
sekadar diklaim."

---

## 2. `agent/watcher.py` — Pemantau Real-Time

**Tugasnya:** mendengar setiap kejadian berkas di `target/` dan
mengorkestrasi respons.

- Memakai pustaka **watchdog**: `Observer` memantau folder secara
  rekursif; `RansomGuardHandler` menerima event `on_modified`,
  `on_deleted`, `on_moved`, `on_created`.
- Kejadian di dalam `.backup/` diabaikan — backup tidak boleh memicu
  alarm, dan pemulihan menulis ke target, bukan ke backup.
- Setiap kejadian diteruskan ke `Detector.register_change()`. Bila
  alarm terpicu, respons dijalankan di **thread terpisah**
  (`_start_response`) agar pemantauan dan atribusi PID tidak ikut
  terblokir selama respons berlangsung.
- Urutan respons (`_respond`): status → SERANGAN TERDETEKSI → cari &
  hentikan pelaku (diulang sampai folder tenang) → hitung berkas
  terenkripsi → pulihkan → verifikasi → status → TERPULIHKAN →
  notifikasi.
- Bila pelaku belum berhenti setelah 6 percobaan, agen **tetap siaga**
  (`attack_active`) dan mencoba lagi pada kejadian berikutnya — agen
  tidak boleh "tuli" setelah satu kegagalan.

**Kalimat kunci:** "Watcher hanya mendengar dan mengorkestrasi; keputusan
'serangan atau bukan' ada di detector, tindakan ada di responder —
satu modul satu tanggung jawab."

---

## 3. `agent/detector.py` — Logika Deteksi

**Tugasnya:** memutuskan apakah sebuah perubahan berkas adalah serangan.

Dua lapis sinyal (*defense in depth*):

1. **File canary berubah** (sinyal utama). Canary adalah file umpan yang
   tidak pernah disentuh pemakaian normal. Pengguna biasa tidak punya
   alasan mengubahnya; ransomware massal pasti menyentuhnya. Karena
   itu sinyal ini nyaris tanpa *false positive*.
2. **Heuristik laju** (sinyal cadangan). Lebih dari 5 berkas berubah
   dalam 2 detik (`RATE_THRESHOLD`, `RATE_WINDOW_SECONDS`) tidak wajar
   untuk manusia. Sinyal ini menangkap ransomware yang mengenkripsi
   dengan urutan acak sehingga canary belum tersentuh.

Detektor juga mencatat `first_change_at` untuk menghitung **latensi
deteksi** (selisih perubahan pertama → alarm), yang ditampilkan di log.

**Mengapa dua sinyal, bukan satu?** Canary saja bisa dilewati ransomware
yang pintar memilih berkas; laju saja bisa salah tuduh saat pengguna
menyalin banyak berkas. Dua sinyal saling menutup kelemahan.

---

## 4. `agent/responder.py` — Atribusi, Kill, Pemulihan

Ini modul paling penting. Tiga tugas:

### 4a. Atribusi PID pelaku (`PidAttributor`)

Masalahnya: pelaku membuka berkas hanya **sesaat** saat menulis
(milisekon). Pemindaian berkas terbuka sekali jalan hampir selalu
meleset. Karena itu atribusi menggabungkan tiga sinyal yang dipantau
terus-menerus oleh thread latar setiap 50 milidetik:

| Sinyal | Skor | Penjelasan |
|---|---|---|
| Berkas terbuka di `target/` | +3 per catatan | Bukti langsung proses menyentuh folder korban |
| Proses baru (lahir setelah agen mulai) | +2 | Ransomware hampir selalu proses baru; baseline diambil saat agen start |
| Referensi path proyek di baris perintah | +2 | Token argv yang menunjuk ke folder proyek (termasuk path relatif) |
| cwd di folder proyek | +1 | Sinyal lemah pendukung |

Proses milik sistem sendiri (agen, dashboard) masuk **daftar putih**
dan tidak pernah jadi tersangka. Tersangka dengan skor ≥ 4
(`KILL_SCORE_THRESHOLD`) dihentikan; seri skor dipecahkan oleh bukti
berkas terbuka terbanyak, lalu proses termuda.

### 4b. Menghentikan pelaku (`kill_pid`)

`terminate()` dulu (sopan, memberi kesempatan proses menutup berkas),
tunggu 3 detik, bila bandel baru `kill()` (paksa). Setelah kill, agen
menunggu folder **tenang** (`wait_until_quiet`: jumlah berkas `.locked`
tidak bertambah selama 0,8 detik) sebelum memulihkan — memulihkan saat
pelaku masih hidup hanya membuat berkas terenkripsi ulang.

### 4c. Pemulihan & verifikasi

- Hapus semua berkas `.locked` dan catatan tebusan.
- Salin ulang setiap berkas dari `.backup/` ke posisi asalnya.
- **Verifikasi SHA-256**: hash berkas hasil pemulihan dibandingkan
  dengan hash awal di `shared/hashes.json`. Hasilnya persen berkas utuh
  (pada pengujian: 100%).

**Kalimat kunci:** "Kami tidak menebak pelaku dari satu sinyal; tiga
sinyal digabung jadi skor, dan pemulihan hanya dimulai setelah folder
terbukti tenang."

---

## 5. `agent/notifier.py` — Notifikasi

Mengirim peringatan ke Telegram lewat Bot API bila variabel lingkungan
`TELEGRAM_BOT_TOKEN` dan `TELEGRAM_CHAT_ID` diisi; bila tidak, hanya
masuk log. Kegagalan jaringan ditangkap (`try/except`) agar agen tidak
ikut mati hanya karena Telegram tidak terjangkau.

---

## 6. `simulator/simulasi_ransom.py` — Penyerang yang Aman

**Tugasnya:** meniru ransomware secara nyata tapi terkendali.

- Mengenkripsi tiap berkas dummy dengan **Fernet** (AES-128-CBC + HMAC
  dari pustaka `cryptography`) — enkripsi sungguhan, bukan mengganti
  nama berkas pura-pura.
- Hasil enkripsi ditulis sebagai `<nama>.locked`, berkas asli dihapus,
  dan di akhir ditinggalkan catatan tebusan `README_RANSOM.txt`.
- **Path guard** (`guard_path`): setiap path di luar folder `target/`
  proyek ditolak; `.backup/` juga ditolak. Pengaman ini ada di kode
  dan tidak bisa dimatikan lewat argumen baris perintah.
- Kunci enkripsi dibuat acak tiap jalan dan **tidak disimpan**.
  Pemulihan tidak dilakukan dengan dekripsi, melainkan dari backup —
  persis strategi pertahanan yang benar di dunia nyata (jangan bayar
  tebusan; pulihkan dari cadangan).

**Kalimat kunci:** "Simulator kami berbahaya hanya di dalam folder
dummy-nya sendiri; di luar itu ia menolak bekerja."

---

## 7. `dashboard/app.py` + `templates/index.html` — Antarmuka Bukti

- Flask melayani dua rute: `/` (halaman) dan `/api/state` (JSON status).
- Halaman menampilkan **lampu status besar**: hijau AMAN, merah
  berdenyut SERANGAN TERDETEKSI, biru TERPULIHKAN; kartu ringkasan
  (waktu deteksi, PID pelaku, berkas terenkripsi sebelum berhenti,
  integritas SHA-256); dan tabel log kejadian.
- Halaman memperbarui diri dengan **polling** `fetch('/api/state')`
  setiap 1 detik — tanpa refresh manual.
- CSS ditulis lokal di dalam berkas (tanpa CDN) agar dashboard tampil
  penuh tanpa internet, sesuai lingkungan demo lokal.

---

## 8. `shared/state.py` — Status Bersama

- Status disimpan di `shared/state.json`; penulisan memakai berkas
  sementara + `os.replace` (atomik) agar dashboard tidak pernah membaca
  berkas setengah jadi.
- Di Linux/WSL, akses dilindungi `flock` antar-proses; di Windows
  jatuh ke lock lokal per proses.
- Fungsi utama: `reset_state()`, `set_status()`, `add_event()`,
  `read_state()`. Setiap event berisi waktu, jenis
  (info/deteksi/respons/pemulihan/verifikasi), keterangan, berkas, PID.

---

## Skenario Before vs After (untuk demo & makalah)

| Aspek | Before (tanpa RansomGuard) | After (dengan RansomGuard) |
|---|---|---|
| Berkas terenkripsi | 12/12 | 1/12 (pelaku dihentikan di berkas pertama) |
| Catatan tebusan | Tertinggal | Tidak sempat ditinggalkan / dibersihkan |
| Waktu deteksi | Tidak ada | <0,1 detik setelah canary tersentuh |
| Pemulihan | Tidak ada (integritas 0%) | Otomatis dari backup, integritas SHA-256 100% |
| Bukti | — | Log real-time + dashboard + hash |

Angka di atas dari pengujian lokal 9 Desember 2026 (lihat README).

---

## Pertanyaan yang Mungkin Ditanyakan Dosen

1. **"Kenapa canary, bukan antivirus biasa?"** — Canary adalah teknik
   honeypot: deteksi berbasis perilaku pada titik yang pasti disentuh
   serangan massal, dengan false positive nyaris nol. Antivirus
   signature-based hanya mengenali malware yang sudah dikenal.
2. **"Kalau ransomware mengenkripsi acak dan melewati canary?"** —
   Heuristik laju (>5 berkas/2 detik) menjadi lapis kedua.
3. **"Bagaimana tahu PID mana pelakunya?"** — Atribusi berlapis:
   berkas terbuka di target, proses baru setelah baseline, referensi
   path proyek; digabung jadi skor dengan daftar putih untuk proses
   sistem sendiri.
4. **"Kenapa backup read-only?"** — Agar backup tidak ikut terenkripsi
   atau ditimpa pelaku; izin 444 membuatnya immutable bagi proses biasa.
5. **"Bukti pemulihannya utuh?"** — SHA-256 tiap berkas dibandingkan
   dengan hash sebelum serangan; hasilnya 100% pada pengujian.
6. **"Kenapa tidak didekripsi saja?"** — Kunci tidak disimpan (sengaja).
   Strategi pertahanan yang benar adalah pemulihan dari cadangan,
   bukan membayar/mengandalkan kunci penyerang.
7. **"Apa kelemahan sistem ini?"** — (Jawab jujur) Ransomware yang
   mengenkripsi sangat lambat bisa menghindari heuristik laju;
   ransomware yang berjalan sebagai proses lama (bukan proses baru)
   melemahkan sinyal proses-baru; dan sistem ini melindungi satu
   folder, bukan seluruh endpoint. Pengembangan: fanotify/audit untuk
   atribusi PID per-event, deteksi entropi berkas, backup terpisah
   di media lain.
8. **"Apakah simulator ini berbahaya?"** — Tidak: path guard menolak
   semua path di luar folder dummy proyek, kunci tidak disimpan, dan
   seluruh pengujian lokal/terisolasi sesuai aturan etika proyek.
