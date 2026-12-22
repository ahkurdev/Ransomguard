"""agent/notifier.py — Pengiriman notifikasi peringatan.

Bila variabel lingkungan TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID diisi,
peringatan dikirim ke Telegram lewat Bot API. Bila tidak diisi, notifikasi
hanya dicatat ke log (mode bawaan) — demo tetap berjalan penuh tanpa token.

Cara mengisi (opsional, untuk demo yang lebih meyakinkan):
    export TELEGRAM_BOT_TOKEN="123456:ABC..."
    export TELEGRAM_CHAT_ID="987654321"
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("ransomguard.notifier")


def send_alert(message: str) -> bool:
    """Kirim peringatan. Mengembalikan True bila terkirim ke Telegram."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

    log.warning("[NOTIFIKASI] %s", message)

    if not token or not chat_id:
        log.info("Telegram tidak dikonfigurasi (env kosong) — notifikasi hanya ke log.")
        return False

    try:
        import requests

        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": f"🚨 RansomGuard: {message}"},
            timeout=10,
        )
        if resp.ok:
            log.info("Notifikasi Telegram terkirim.")
            return True
        log.error("Telegram menolak permintaan: HTTP %s", resp.status_code)
    except Exception as exc:  # jaringan mati dsb. — jangan sampai agen ikut mati
        log.error("Gagal mengirim Telegram: %s", exc)
    return False
