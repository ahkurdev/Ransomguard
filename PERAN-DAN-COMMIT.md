# Pembagian Peran & Rencana Commit — Kelompok 1

Ketentuan proyek: 5 peran wajib, 1 anggota = 1 peran, dan commit
history GitHub harus menunjukkan kontribusi nyata tiap anggota dari
akun masing-masing. Dokumen ini memetakan peran ke modul dan mengatur
cara commit agar riwayatnya sah.

## Peta Peran → Modul

| Peran Wajib | Modul yang Dimiliki | Berkas |
|---|---|---|
| Project Lead & Security Architect | Arsitektur, integrasi, status bersama | `shared/state.py`, `setup_target.py`, `verify.py`, koordinasi |
| Core Engine Developer (Blue Team) | Mesin pertahanan | `agent/watcher.py`, `agent/detector.py`, `agent/responder.py` |
| Attack Simulator & QA Tester (Red Team) | Simulator + pengujian | `simulator/simulasi_ransom.py`, skenario Before/After |
| Frontend/Dashboard & Alert Developer | Antarmuka & notifikasi | `dashboard/app.py`, `dashboard/templates/index.html`, `agent/notifier.py` |
| Technical Writer & Documentation Lead | Dokumentasi & makalah | `README.md`, `PENJELASAN-KODE.md`, `MAKALAH-BAB3-RANCANGAN.md`, lampiran |

Anggota Kelompok 1: Ahmad Kurniawan, Adji Bhawantu, Yudi Ramanda,
Muhamad Faza Herdianto, Emi Rahmawati. **Tentukan siapa memegang peran
apa bersama-sama**, lalu isi tabel di MAKALAH-BAB3-RANCANGAN.md.

## Rencana Commit GitHub

1. **Buat repositori** GitHub kelompok (satu repo, publik atau privat
   sesuai arahan dosen). Project Lead membuat repo dan mengundang
   keempat anggota lain sebagai collaborator.
2. **Commit awal** oleh Project Lead: struktur proyek + `shared/`,
   `setup_target.py`, `requirements.txt`, `.gitignore`.
3. **Commit per modul oleh pemiliknya** — masing-masing anggota
   meng-commit modulnya dari akun GitHub sendiri, misalnya:
   - Blue Team: `feat(agent): watcher, detector, responder`
   - Red Team: `feat(simulator): simulasi_ransom dengan path guard`
   - Frontend: `feat(dashboard): lampu status dan log real-time`
   - Writer: `docs: README, penjelasan kode, draf BAB III`
4. **Commit perbaikan hasil pengujian** oleh QA (Red Team) dan
   perbaikan integrasi oleh Lead — riwayat commit yang hidup lebih
   meyakinkan daripada satu commit besar.
5. **Jangan** meng-commit `.venv/`, `shared/state.json`, dan berkas
   hasil enkripsi uji (sudah diatur `.gitignore`).

> Prototipe ini diserahkan sebagai satu folder utuh dengan repo git
> lokal (commit awal atas nama Ahmad Kurniawan). Agar commit history
> menunjukkan kontribusi tiap anggota, kelompok perlu membuat repo
> GitHub baru dan membagi commit per modul seperti rencana di atas —
> jangan sekadar push satu commit untuk berlima.

## Sebelum Presentasi

- [ ] Repo GitHub kelompok dibuat; semua anggota jadi collaborator
- [ ] Peran ditetapkan dan diisi ke tabel BAB III
- [ ] Tiap anggota commit modulnya dari akun sendiri
- [ ] Tiap anggota membaca PENJELASAN-KODE.md bagian modulnya
- [ ] Demo diuji di laptop presentasi (setup → watcher → dashboard → simulator)
- [ ] Video demo cadangan 3–5 menit direkam (YouTube Unlisted/Drive)
- [ ] Slide 10–12 dibuat; makalah BAB I–IV + lampiran selesai
- [ ] (Opsional) Token Telegram diisi untuk notifikasi demo
