"""agent/notifier.py — Pengiriman notifikasi multi-kanal (Telegram, Webhook, SMTP Email).

Env opsional:
- Telegram : TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
- Webhook  : RANSOMGUARD_WEBHOOK_URL (Discord/Slack/generic JSON)
- SMTP     : RANSOMGUARD_SMTP_HOST, RANSOMGUARD_SMTP_PORT (587),
             RANSOMGUARD_SMTP_USER, RANSOMGUARD_SMTP_PASS,
             RANSOMGUARD_SMTP_FROM, RANSOMGUARD_SMTP_TO
"""
from __future__ import annotations

import logging
import os
import smtplib
from email.message import EmailMessage

log = logging.getLogger("ransomguard.notifier")


def _send_telegram(message: str) -> bool:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return False
    try:
        import requests

        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": f"RansomGuard: {message}"},
            timeout=10,
        )
        return bool(resp.ok)
    except Exception as exc:
        log.error("Gagal mengirim Telegram: %s", exc)
        return False


def _send_webhook(message: str) -> bool:
    url = os.environ.get("RANSOMGUARD_WEBHOOK_URL", "").strip()
    if not url:
        return False
    try:
        import requests

        payload = {"content": f"[RansomGuard] {message}", "text": f"[RansomGuard] {message}"}
        resp = requests.post(url, json=payload, timeout=10)
        return bool(resp.ok)
    except Exception as exc:
        log.error("Gagal mengirim webhook: %s", exc)
        return False


def _send_smtp(message: str) -> bool:
    host = os.environ.get("RANSOMGUARD_SMTP_HOST", "").strip()
    to_addr = os.environ.get("RANSOMGUARD_SMTP_TO", "").strip()
    if not host or not to_addr:
        return False
    port = int(os.environ.get("RANSOMGUARD_SMTP_PORT", "587"))
    user = os.environ.get("RANSOMGUARD_SMTP_USER", "").strip()
    pwd = os.environ.get("RANSOMGUARD_SMTP_PASS", "").strip()
    from_addr = os.environ.get("RANSOMGUARD_SMTP_FROM", user or "ransomguard@localhost").strip()
    try:
        msg = EmailMessage()
        msg["Subject"] = "[RansomGuard] Peringatan Keamanan"
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg.set_content(message)
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.starttls()
            if user and pwd:
                smtp.login(user, pwd)
            smtp.send_message(msg)
        return True
    except Exception as exc:
        log.error("Gagal mengirim email SMTP: %s", exc)
        return False


def send_alert(message: str) -> bool:
    log.warning("[NOTIFIKASI] %s", message)
    sent = any((_send_telegram(message), _send_webhook(message), _send_smtp(message)))
    if not sent:
        log.info("Kanal eksternal tidak dikonfigurasi — notifikasi tercatat di log & SQLite.")
    return sent
