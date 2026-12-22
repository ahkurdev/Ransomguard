@echo off
rem RansomGuard - launcher demo otomatis (klik dua kali saja)
cd /d "%~dp0"

echo [1/4] Menyiapkan folder target...
python setup_target.py
if errorlevel 1 ( echo GAGAL setup. & pause & exit /b 1 )

echo [2/4] Menjalankan dashboard (jendela baru)...
start "RansomGuard Dashboard" cmd /k "python dashboard\app.py"

echo [3/4] Menjalankan agen pemantau (jendela baru)...
start "RansomGuard Agent" cmd /k "python agent\watcher.py"

echo [4/4] Membuka browser...
timeout /t 3 /nobreak >nul
start http://127.0.0.1:5000

echo.
echo Semua komponen berjalan. Tekan S lalu Enter untuk memulai serangan simulasi,
echo atau tutup jendela ini untuk demo manual.
set /p go=Mulai serangan? (S/T):
if /i "%go%"=="S" (
    start "Simulator" cmd /k "python simulator\simulasi_ransom.py"
)
echo Selesai. Dashboard: http://127.0.0.1:5000
pause
