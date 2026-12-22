"""dashboard/app.py — Web Dashboard RansomGuard (Login + Upload Universal + HMAC-SHA256).

Fitur keamanan utama:
- Seluruh halaman & API pengguna wajib login (`/login`, hashing scrypt, anti brute-force).
- Cookie sesi HttpOnly + SameSite=Lax (+ Secure bila RANSOMGUARD_COOKIE_SECURE=1).
- Proteksi CSRF berbasis HMAC-SHA256 pada semua aksi mutasi (POST/DELETE).
- Endpoint komunikasi Poller Linux (`/api/agent/*`) diverifikasi dengan
  HMAC-SHA256 request signature + timestamp TTL + nonce anti-replay.
- Upload menerima SEMUA jenis file (gambar, dokumen, arsip, biner, dll.),
  nama asli disanitasi (anti path traversal), disimpan dengan ID UUID di
  zona `DATA_DIR/uploads/`, otomatis dicadangkan read-only ke `BACKUP_DIR/uploads/`
  yang TERPISAH, dan ditandatangani SHA-256 + HMAC-SHA256 di `manifest.json`.
- Download selalu dipaksa sebagai attachment (`nosniff`) dan diverifikasi
  integritasnya terlebih dahulu.
"""
from __future__ import annotations

import functools
import mimetypes
import os
import secrets
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from agent import responder
from shared import auth, config, db, security, state

config.ensure_zones()
security.get_hmac_key()
auth.ensure_default_admin()

app = Flask(__name__)
app.config.update(
    SECRET_KEY=security.get_flask_secret(),
    MAX_CONTENT_LENGTH=config.MAX_CONTENT_LENGTH,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("RANSOMGUARD_COOKIE_SECURE", "0") == "1",
    SESSION_COOKIE_NAME="rg_session",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

SAFE_PREVIEW_MIMES = {"image/png", "image/jpeg", "image/gif", "image/webp"}


def _get_csrf() -> str:
    nonce = session.get("csrf_nonce")
    if not nonce:
        nonce = secrets.token_hex(16)
        session["csrf_nonce"] = nonce
    return security.generate_csrf_token(nonce)


def _check_csrf() -> bool:
    nonce = session.get("csrf_nonce", "")
    token = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or ((request.get_json(silent=True) or {}).get("csrf_token") if request.is_json else None)
    )
    return security.verify_csrf_token(nonce, token)


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Autentikasi diperlukan."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def csrf_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not _check_csrf():
            return jsonify({"error": "Token CSRF tidak valid atau kadaluarsa."}), 403
        return view(*args, **kwargs)

    return wrapped


def hmac_agent_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        body = request.get_data(cache=True) or b""
        ok, reason = security.verify_request_signature(request.method, request.path, body, request.headers)
        if not ok:
            security.append_audit(
                "deteksi",
                f"Permintaan agent ditolak ({request.path}): {reason}",
                actor=f"agent:{request.remote_addr}",
            )
            return jsonify({"error": f"HMAC tidak valid: {reason}"}), 401
        return view(*args, **kwargs)

    return wrapped


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self'"
    )
    if request.path.startswith("/api/") or request.path == "/login":
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def too_large(exc):
    return jsonify({"error": f"Ukuran file melebihi batas maksimum ({config.MAX_UPLOAD_MB} MB)."}), 413


# ---------------------------------------------------------------------------
# Autentikasi (Login / Logout)
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user") and request.method == "GET":
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        if not _check_csrf():
            error = "Token keamanan (CSRF) tidak valid. Muat ulang halaman."
        else:
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            ip = request.remote_addr or "unknown"
            ok, msg = auth.verify_credentials(username, password, ip)
            if ok:
                session.clear()
                session.permanent = True
                session["user"] = username
                session["login_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                session["csrf_nonce"] = secrets.token_hex(16)
                return redirect(url_for("index"))
            error = msg

    return render_template(
        "login.html",
        error=error,
        csrf_token=_get_csrf(),
        key_fp=security.key_fingerprint(),
    )


@app.route("/logout", methods=["POST"])
@login_required
@csrf_required
def logout():
    user = session.get("user", "unknown")
    security.append_audit("auth", "Logout berhasil", actor=user)
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Halaman Utama & Status
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    return render_template(
        "index.html",
        initial=state.read_state(),
        username=session.get("user", "admin"),
        csrf_token=_get_csrf(),
        zones=config.describe_zones(),
        max_upload_mb=config.MAX_UPLOAD_MB,
        key_fp=security.key_fingerprint(),
    )


@app.route("/api/state")
@login_required
def api_state():
    s = state.read_state()
    manifest, manifest_valid, _ = security.load_manifest()
    files = manifest.get("files") or {}
    audit_ok, audit_count, audit_msg = security.verify_audit_chain()
    s["zones"] = config.describe_zones()
    s["key_fingerprint"] = security.key_fingerprint()
    s["manifest_valid"] = manifest_valid
    s["audit_chain_valid"] = audit_ok
    s["audit_entries"] = audit_count
    s["audit_reason"] = audit_msg
    s["db"] = db.db_stats()
    s["total_protected_files"] = len(files)
    s["total_uploads"] = sum(1 for r in files.values() if r.get("kind") == "upload")
    s["total_canaries"] = sum(1 for r in files.values() if r.get("kind") == "canary")
    return jsonify(s)


@app.route("/api/mode", methods=["POST"])
@login_required
@csrf_required
def api_mode():
    mode = (request.get_json(silent=True) or {}).get("mode")
    if mode not in ("auto", "manual"):
        return jsonify({"error": "mode harus auto|manual"}), 400
    s = state.read_state()
    s["mode"] = mode
    state.write_state(s)
    state.add_event("info", f"Mode respons diubah ke {mode.upper()} oleh {session['user']}", actor=session["user"])
    return jsonify({"mode": mode})


@app.route("/api/command", methods=["POST"])
@login_required
@csrf_required
def api_command():
    cmd = (request.get_json(silent=True) or {}).get("command")
    if cmd not in ("attack", "respond", "reset"):
        return jsonify({"error": "command harus attack|respond|reset"}), 400
    state.set_command(cmd)
    security.append_audit("info", f"Perintah '{cmd}' dikirim dari dashboard", actor=session["user"])
    return jsonify({"command": cmd})


@app.route("/api/security/verify", methods=["POST"])
@login_required
@csrf_required
def api_security_verify():
    res = responder.verify_integrity_full()
    state.set_status(
        state.read_state().get("status", state.STATUS_AMAN),
        integrity_percent=res["data_percent"],
        backup_integrity_percent=res["backup_percent"],
        manifest_valid=res["manifest_valid"],
        audit_chain_valid=res["audit_chain_valid"],
        hmac_ok=bool(
            res["manifest_valid"]
            and res["audit_chain_valid"]
            and res["data_percent"] == 100.0
            and res["backup_percent"] == 100.0
        ),
    )
    state.add_event(
        "verifikasi",
        f"Audit manual: DATA {res['data_percent']:.1f}%, BACKUP {res['backup_percent']:.1f}%, "
        f"Manifest HMAC {'VALID' if res['manifest_valid'] else 'INVALID'}, "
        f"Audit Chain {'VALID' if res['audit_chain_valid'] else 'INVALID'}",
        actor=session["user"],
    )
    return jsonify(res)


# ---------------------------------------------------------------------------
# Sistem Upload Universal (segala jenis file) + Backup Vault Terpisah
# ---------------------------------------------------------------------------
def _find_upload_by_id(file_id: str) -> tuple[str, dict] | tuple[None, None]:
    manifest, valid, _ = security.load_manifest()
    if not valid:
        return None, None
    for rel, rec in (manifest.get("files") or {}).items():
        if rec.get("kind") == "upload" and rec.get("file_id") == file_id:
            return rel, rec
    return None, None


@app.route("/api/files", methods=["GET"])
@login_required
def api_files_list():
    manifest, valid, reason = security.load_manifest()
    uploads = []
    for rel, rec in sorted((manifest.get("files") or {}).items()):
        if rec.get("kind") != "upload":
            continue
        data_ok, data_msg = security.verify_file_record(rec, config.DATA_DIR / rel)
        bak_ok, bak_msg = security.verify_file_record(rec, config.BACKUP_DIR / rel)
        mime = rec.get("mime_type") or "application/octet-stream"
        uploads.append(
            {
                "file_id": rec.get("file_id"),
                "original_name": rec.get("original_name"),
                "rel_path": rel,
                "size": rec.get("size"),
                "mime_type": mime,
                "is_image": mime in SAFE_PREVIEW_MIMES,
                "sha256": rec.get("sha256"),
                "file_hmac": rec.get("file_hmac"),
                "uploaded_by": rec.get("uploaded_by"),
                "uploaded_at": rec.get("uploaded_at"),
                "data_ok": data_ok,
                "data_status": data_msg,
                "backup_ok": bak_ok,
                "backup_status": bak_msg,
            }
        )
    uploads.sort(key=lambda x: x.get("uploaded_at") or "", reverse=True)
    return jsonify({"manifest_valid": valid, "manifest_reason": reason, "files": uploads})


@app.route("/api/upload", methods=["POST"])
@login_required
@csrf_required
def api_upload():
    incoming = request.files.getlist("files")
    if not incoming and "file" in request.files:
        incoming = [request.files["file"]]
    if not incoming:
        return jsonify({"error": "Tidak ada file yang dipilih."}), 400

    config.ensure_zones()
    uploaded = []
    for fobj in incoming:
        if not fobj or not fobj.filename:
            continue
        orig_name = security.sanitize_original_filename(fobj.filename)
        ext = security.safe_storage_extension(orig_name)
        file_id = uuid.uuid4().hex
        storage_name = f"{file_id}{ext}"
        rel_path = f"uploads/{storage_name}"
        dest = (config.DATA_DIR / rel_path).resolve()

        # Pastikan path benar-benar di dalam UPLOAD_DIR
        if config.UPLOAD_DIR.resolve() not in dest.parents:
            return jsonify({"error": "Path upload tidak sah."}), 400

        # Tulis file sementara lalu hitung SHA-256 + HMAC-SHA256 & tanda tangani manifest
        # SEBELUM memindahkannya (atomic rename) agar watcher tidak salah memicu alarm.
        tmp_dest = config.STATE_DIR / f".upload_{file_id}.tmp"
        fobj.save(str(tmp_dest))
        try:
            mime_type = (fobj.mimetype or "").strip() or mimetypes.guess_type(orig_name)[0] or "application/octet-stream"
            record = security.build_file_record(
                rel_path,
                tmp_dest,
                kind="upload",
                original_name=orig_name,
                file_id=file_id,
                mime_type=mime_type,
                uploaded_by=session["user"],
            )
            # 1) Simpan salinan immutable di vault BACKUP_DIR terpisah terlebih dahulu
            responder.backup_single_file(rel_path, tmp_dest)
            # 2) Tulis & tanda tangani manifest.json (SHA-256 + HMAC-SHA256) sebelum masuk DATA_DIR
            security.upsert_manifest_file(record)
            # 3) Pindahkan ke DATA_DIR/uploads/
            config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            os.replace(tmp_dest, dest)
        finally:
            if tmp_dest.exists():
                try:
                    tmp_dest.unlink()
                except OSError:
                    pass

        state.add_event(
            "info",
            f"Upload terproteksi: {orig_name} ({record['size']} byte) | "
            f"SHA-256 {record['sha256'][:12]}… | backup vault terpisah OK",
            filename=orig_name,
            actor=session["user"],
        )
        uploaded.append(
            {
                "file_id": file_id,
                "original_name": orig_name,
                "size": record["size"],
                "mime_type": mime_type,
                "sha256": record["sha256"],
                "file_hmac": record["file_hmac"],
            }
        )

    if not uploaded:
        return jsonify({"error": "Tidak ada file valid yang diunggah."}), 400
    return jsonify({"uploaded": uploaded, "count": len(uploaded)}), 201


@app.route("/api/files/<file_id>/download", methods=["GET"])
@login_required
def api_file_download(file_id: str):
    rel, rec = _find_upload_by_id(file_id)
    if not rel or not rec:
        abort(404)
    path = (config.DATA_DIR / rel).resolve()
    ok, reason = security.verify_file_record(rec, path)
    if not ok:
        # Fallback aman: cek apakah salinan vault backup utuh
        bak = (config.BACKUP_DIR / rel).resolve()
        bak_ok, bak_reason = security.verify_file_record(rec, bak)
        if not bak_ok:
            return jsonify({"error": f"Integritas gagal (DATA: {reason}, BACKUP: {bak_reason})."}), 409
        path = bak
    return send_file(
        path,
        as_attachment=True,
        download_name=rec.get("original_name") or path.name,
        mimetype="application/octet-stream",
    )


@app.route("/api/files/<file_id>/preview", methods=["GET"])
@login_required
def api_file_preview(file_id: str):
    rel, rec = _find_upload_by_id(file_id)
    if not rel or not rec:
        abort(404)
    mime = rec.get("mime_type") or ""
    if mime not in SAFE_PREVIEW_MIMES:
        abort(415)
    path = (config.DATA_DIR / rel).resolve()
    ok, _ = security.verify_file_record(rec, path)
    if not ok:
        bak = (config.BACKUP_DIR / rel).resolve()
        bak_ok, _ = security.verify_file_record(rec, bak)
        if not bak_ok:
            abort(409)
        path = bak
    return send_file(path, as_attachment=False, mimetype=mime)


@app.route("/api/files/<file_id>", methods=["DELETE"])
@login_required
@csrf_required
def api_file_delete(file_id: str):
    rel, rec = _find_upload_by_id(file_id)
    if not rel or not rec:
        return jsonify({"error": "File tidak ditemukan."}), 404
    responder.delete_from_vault_and_data(rel)
    state.add_event(
        "info",
        f"File dihapus dari DATA_DIR & vault BACKUP_DIR: {rec.get('original_name')}",
        filename=rec.get("original_name"),
        actor=session["user"],
    )
    return jsonify({"deleted": file_id})


# ---------------------------------------------------------------------------
# Endpoint Server-to-Server untuk Linux Poller (HMAC-SHA256 + Anti-Replay)
# ---------------------------------------------------------------------------
@app.route("/api/agent/heartbeat", methods=["POST"])
@hmac_agent_required
def api_agent_heartbeat():
    data = request.get_json(silent=True) or {}
    cur = state.read_state()
    cur["poller_last_seen"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur["poller_mode"] = str(data.get("mode", "polling"))[:32]
    cur["poller_host"] = str(data.get("host", "unknown"))[:64]
    cur["manifest_valid"] = bool(data.get("manifest_valid", True))
    cur["audit_chain_valid"] = bool(data.get("audit_chain_valid", True))
    if data.get("data_percent") is not None:
        cur["integrity_percent"] = float(data["data_percent"])
    if data.get("backup_percent") is not None:
        cur["backup_integrity_percent"] = float(data["backup_percent"])
    cur["hmac_ok"] = bool(
        cur["manifest_valid"]
        and cur["audit_chain_valid"]
        and (data.get("issue_count", 0) == 0)
    )
    state.write_state(cur)
    return jsonify({"ok": True})


@app.route("/api/agent/event", methods=["POST"])
@hmac_agent_required
def api_agent_event():
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind", "info"))[:24]
    message = str(data.get("message", ""))[:500]
    host = str(data.get("host", "poller"))[:64]
    if kind == "deteksi":
        state.set_status(state.STATUS_SERANGAN, detected_at=state._now(), hmac_ok=False)
    state.add_event(kind, message, actor=f"poller:{host}")
    return jsonify({"ok": True})


if __name__ == "__main__":
    host = os.environ.get("RANSOMGUARD_HOST", "127.0.0.1")
    port = int(os.environ.get("RANSOMGUARD_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
