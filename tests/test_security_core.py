"""tests/test_security_core.py — Unit test otomatis RansomGuard (pytest)."""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RANSOMGUARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("RANSOMGUARD_UPLOAD_DIR", str(tmp_path / "data" / "uploads"))
    monkeypatch.setenv("RANSOMGUARD_BACKUP_DIR", str(tmp_path / "vault"))
    monkeypatch.setenv("RANSOMGUARD_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RANSOMGUARD_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("RANSOMGUARD_ENCRYPT_BACKUP", "1")
    monkeypatch.setenv("RANSOMGUARD_ADMIN_PASS", "StrongAdmin!123")

    import shared.config as cfg
    import shared.db as db
    import shared.security as sec
    import shared.auth as auth
    import shared.state as st
    import agent.responder as resp

    importlib.reload(cfg)
    importlib.reload(db)
    importlib.reload(sec)
    importlib.reload(auth)
    importlib.reload(st)
    importlib.reload(resp)
    cfg.ensure_zones()
    db.init_db()
    return cfg, db, sec, auth, st, resp


def test_zone_isolation(isolated_env):
    cfg, *_ = isolated_env
    cfg.validate_isolation()
    assert cfg.BACKUP_DIR != cfg.DATA_DIR
    assert cfg.DATA_DIR not in cfg.BACKUP_DIR.parents
    assert cfg.BACKUP_DIR not in cfg.DATA_DIR.parents


def test_encrypted_backup_and_hmac_verify(isolated_env):
    cfg, db, sec, auth, st, resp = isolated_env
    src = cfg.DATA_DIR / "secret.txt"
    payload = b"Data rahasia terenkripsi di vault!"
    src.write_bytes(payload)

    bak_path, is_enc = resp.backup_single_file("secret.txt", src, cfg.BACKUP_DIR)
    assert is_enc is True
    raw_bak = bak_path.read_bytes()
    assert raw_bak.startswith(sec.BACKUP_ENC_MAGIC)
    assert payload not in raw_bak  # Tidak boleh tersimpan plaintext!

    rec = sec.build_file_record("secret.txt", src, kind="upload", encrypted_backup=True, file_id="f1")
    sec.upsert_manifest_file(rec)

    res = resp.verify_integrity_full(cfg.DATA_DIR, cfg.BACKUP_DIR)
    assert res["manifest_valid"] is True
    assert res["data_percent"] == 100.0
    assert res["backup_percent"] == 100.0
    assert res["backup_encrypted"] is True

    # Simulasi kerusakan di DATA_DIR -> pulihkan dari vault terenkripsi
    src.write_bytes(b"TERENKRIPSI_RANSOMWARE")
    bad = resp.verify_integrity_full(cfg.DATA_DIR, cfg.BACKUP_DIR)
    assert bad["data_percent"] == 0.0 and bad["backup_percent"] == 100.0

    resp.restore_from_backup(cfg.DATA_DIR, cfg.BACKUP_DIR)
    assert src.read_bytes() == payload
    after = resp.verify_integrity_full(cfg.DATA_DIR, cfg.BACKUP_DIR)
    assert after["data_percent"] == 100.0


def test_audit_chain_tamper_detection(isolated_env):
    _, db, sec, *_ = isolated_env
    sec.append_audit("info", "Entri pertama", actor="sys")
    sec.append_audit("verifikasi", "Entri kedua", actor="sys")
    ok, count, _ = sec.verify_audit_chain()
    assert ok is True and count == 2

    with db.connect() as conn:
        conn.execute("UPDATE audit_logs SET message = 'DIMANIPULASI' WHERE seq = 1")
    ok2, _, reason = sec.verify_audit_chain()
    assert ok2 is False and "tidak cocok" in reason.lower()


def test_persistent_lockout_rbac_and_totp(isolated_env):
    _, db, sec, auth, *_ = isolated_env
    user, _ = auth.ensure_default_admin()
    assert user == "admin"

    # Buat viewer
    auth.create_user("viewer1", "ViewerPass!123", role="viewer", actor="admin")
    ok, _, info = auth.verify_credentials("viewer1", "ViewerPass!123", "10.0.0.1")
    assert ok is True and info["role"] == "viewer"

    # Brute-force lockout persisten di SQLite
    for _ in range(auth.MAX_ATTEMPTS):
        ok_fail, _, _ = auth.verify_credentials("viewer1", "wrong-pw", "10.0.0.9")
        assert ok_fail is False
    locked, rem = auth.is_locked_out("viewer1", "10.0.0.9")
    assert locked is True and rem > 0

    # Session create & revoke
    sid = auth.create_session_record("admin", "127.0.0.1", "pytest")
    assert auth.touch_session(sid) is True
    auth.revoke_session(sid, actor="admin")
    assert auth.touch_session(sid) is False

    # 2FA TOTP round-trip
    secret, uri = auth.setup_totp("admin")
    assert uri.startswith("otpauth://totp/")
    import time
    code = auth._totp_at(secret, int(time.time() // 30))
    assert auth.enable_totp("admin", code) is True
    ok_no_totp, _, meta = auth.verify_credentials("admin", "StrongAdmin!123", "127.0.0.2")
    assert ok_no_totp is False and meta and meta.get("need_totp") is True
    ok_with_totp, _, _ = auth.verify_credentials("admin", "StrongAdmin!123", "127.0.0.2", totp_code=code)
    assert ok_with_totp is True


def test_api_hmac_replay_and_filename_safety(isolated_env):
    _, db, sec, *_ = isolated_env
    body = json.dumps({"hello": "world"}).encode("utf-8")
    hdrs = sec.sign_request_headers("POST", "/api/agent/heartbeat", body)
    assert sec.verify_request_signature("POST", "/api/agent/heartbeat", body, hdrs)[0] is True
    # Replay harus ditolak!
    assert sec.verify_request_signature("POST", "/api/agent/heartbeat", body, hdrs)[0] is False
    assert sec.sanitize_original_filename("../../etc/passwd") == "passwd"
    assert sec.is_risky_filename("payload.exe") is True
    assert sec.is_risky_filename("photo.png") is False


def test_db_snapshot(isolated_env):
    cfg, db, *_ = isolated_env
    snap = db.snapshot_db(keep_last=3)
    assert snap.exists()
    assert cfg.DB_BACKUP_DIR in snap.parents


def test_enterprise_sniff_ratelimit_signed_url_and_adapter(isolated_env):
    cfg, db, sec, *_ = isolated_env
    import shared.enterprise as ent
    importlib.reload(ent)

    # Magic bytes sniffing (PNG dengan nama palsu .txt tetap terdeteksi image/png)
    fake_txt = cfg.DATA_DIR / "fake.txt"
    fake_txt.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    assert ent.sniff_mime(fake_txt, fallback="text/plain") == "image/png"

    # Rate limit sliding window
    for _ in range(3):
        assert ent.check_rate_limit("testb", "1.2.3.4", 3)[0] is True
    assert ent.check_rate_limit("testb", "1.2.3.4", 3)[0] is False

    # Signed download token valid & tolak file_id salah / tamper
    tok, exp = ent.create_signed_download_token("file123", ttl_seconds=60)
    assert exp > 0
    assert ent.verify_signed_download_token("file123", tok)[0] is True
    assert ent.verify_signed_download_token("other999", tok)[0] is False
    assert ent.verify_signed_download_token("file123", tok + "A")[0] is False

    # Storage quota check
    ok_q, _, _ = ent.check_storage_quota(1024)
    assert ok_q is True

    # PostgreSQL SQL dialect adapter
    pg_wrap = db.DBConnection(None, "postgres")
    assert "%s" in pg_wrap._adapt_sql("SELECT * FROM users WHERE username = ?")
    adapted = pg_wrap._adapt_sql("INSERT OR IGNORE INTO folders(name) VALUES (?)")
    assert "ON CONFLICT DO NOTHING" in adapted and "%s" in adapted

