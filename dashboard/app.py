"""dashboard/app.py — Hardened Flask API (Login, RBAC, 2FA TOTP, Multi-Node, Vault Terenkripsi, SQLite)."""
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

from io import BytesIO

from agent import responder
from shared import auth, config, db, enterprise, security, state

config.ensure_zones()
db.init_db()
security.get_hmac_key()
security.get_backup_key()
auth.ensure_default_admin()
enterprise.configure_logging()

# Metrik sederhana untuk /metrics (Prometheus)
_METRICS = {"http_requests": 0, "uploads_ok": 0, "uploads_blocked": 0, "login_fail": 0}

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
        if not session.get("user") or not auth.touch_session(session.get("sid")):
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "Autentikasi diperlukan atau sesi telah dicabut."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify({"error": "Akses ditolak: hanya role admin."}), 403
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


@app.before_request
def enforce_rate_limits():
    _METRICS["http_requests"] += 1
    if request.path in ("/healthz", "/readyz"):
        return None
    ip = request.headers.get("X-Real-IP") or request.remote_addr or "unknown"
    if request.path == "/login" and request.method == "POST":
        ok, retry = enterprise.check_rate_limit("login", ip, config.RATE_LIMIT_LOGIN_PER_MIN)
        if not ok:
            return jsonify({"error": f"Rate limit login tercapai. Coba lagi dalam {retry} dtk."}), 429
    elif request.path == "/api/upload" and request.method == "POST":
        ok, retry = enterprise.check_rate_limit("upload", ip, config.RATE_LIMIT_UPLOAD_PER_MIN)
        if not ok:
            return jsonify({"error": f"Rate limit upload tercapai. Coba lagi dalam {retry} dtk."}), 429
    elif request.path.startswith("/api/"):
        ok, retry = enterprise.check_rate_limit("api", ip, config.RATE_LIMIT_API_PER_MIN)
        if not ok:
            return jsonify({"error": f"Terlalu banyak permintaan. Coba lagi dalam {retry} dtk."}), 429
    return None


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


@app.route("/healthz", methods=["GET"])
def healthz():
    return jsonify({"status": "ok", "service": "ransomguard"}), 200


@app.route("/readyz", methods=["GET"])
def readyz():
    db_ok, db_msg = db.ping()
    iso_ok = True
    iso_msg = "OK"
    try:
        config.validate_isolation()
    except RuntimeError as exc:
        iso_ok = False
        iso_msg = str(exc)
    ok = db_ok and iso_ok
    return jsonify(
        {
            "ready": ok,
            "db": db_msg,
            "db_engine": "PostgreSQL" if config.is_postgres() else "SQLite",
            "isolation": iso_msg,
            "clamav_enabled": bool(config.CLAMAV_HOST),
            "encrypt_backup": config.ENCRYPT_BACKUP,
        }
    ), (200 if ok else 503)


@app.route("/metrics", methods=["GET"])
def metrics():
    # Lindungi metrik di produksi: hanya loopback / agent HMAC / operator login
    ip = request.remote_addr or ""
    allowed = (ip in ("127.0.0.1", "::1")) or bool(session.get("user"))
    if not allowed:
        body = b""
        ok, _ = security.verify_request_signature(request.method, request.path, body, request.headers)
        if not ok:
            return jsonify({"error": "Akses metrik dibatasi."}), 403
    dstats = db.db_stats()
    lines = [
        "# HELP ransomguard_http_requests_total Total HTTP requests processed",
        "# TYPE ransomguard_http_requests_total counter",
        f"ransomguard_http_requests_total {_METRICS['http_requests']}",
        "# HELP ransomguard_uploads_total Total accepted uploads",
        "# TYPE ransomguard_uploads_total counter",
        f"ransomguard_uploads_total {_METRICS['uploads_ok']}",
        "# HELP ransomguard_uploads_blocked_total Total uploads blocked by ClamAV/quota",
        "# TYPE ransomguard_uploads_blocked_total counter",
        f"ransomguard_uploads_blocked_total {_METRICS['uploads_blocked']}",
        "# HELP ransomguard_login_failures_total Total failed login attempts",
        "# TYPE ransomguard_login_failures_total counter",
        f"ransomguard_login_failures_total {_METRICS['login_fail']}",
        "# HELP ransomguard_protected_files Current count of protected files",
        "# TYPE ransomguard_protected_files gauge",
        f"ransomguard_protected_files {dstats['files']}",
        "# HELP ransomguard_nodes_registered Registered Linux poller nodes",
        "# TYPE ransomguard_nodes_registered gauge",
        f"ransomguard_nodes_registered {dstats['nodes']}",
        "# HELP ransomguard_audit_entries Total tamper-evident audit rows",
        "# TYPE ransomguard_audit_entries gauge",
        f"ransomguard_audit_entries {dstats['audit_logs']}",
    ]
    return ("\n".join(lines) + "\n", 200, {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"})


# ---------------------------------------------------------------------------
# Autentikasi (Login, Logout, 2FA TOTP)
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user") and auth.touch_session(session.get("sid")) and request.method == "GET":
        return redirect(url_for("index"))

    error = None
    need_totp = False
    prefill_user = ""
    if request.method == "POST":
        if not _check_csrf():
            error = "Token keamanan (CSRF) tidak valid. Muat ulang halaman."
        else:
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            totp_code = (request.form.get("totp_code") or "").strip()
            prefill_user = username
            ip = request.remote_addr or "unknown"
            ok, msg, info = auth.verify_credentials(username, password, ip, totp_code=totp_code)
            if ok and info:
                sid = auth.create_session_record(info["username"], ip, request.headers.get("User-Agent", ""))
                session.clear()
                session.permanent = True
                session["user"] = info["username"]
                session["role"] = info["role"]
                session["sid"] = sid
                session["login_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                session["csrf_nonce"] = secrets.token_hex(16)
                return redirect(url_for("index"))
            error = msg
            _METRICS["login_fail"] += 1
            need_totp = bool(info and info.get("need_totp"))

    return render_template(
        "login.html",
        error=error,
        need_totp=need_totp,
        prefill_user=prefill_user,
        csrf_token=_get_csrf(),
        key_fp=security.key_fingerprint(),
        db_engine="PostgreSQL" if config.is_postgres() else "SQLite",
        db_mode="MVCC" if config.is_postgres() else "WAL",
    )


@app.route("/logout", methods=["POST"])
@login_required
@csrf_required
def logout():
    user = session.get("user", "unknown")
    sid = session.get("sid")
    if sid:
        auth.revoke_session(sid, actor=user)
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Halaman Utama & State
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    me = auth.get_user(session["user"]) or {}
    return render_template(
        "index.html",
        initial=state.read_state(),
        username=session.get("user", "admin"),
        role=session.get("role", "viewer"),
        totp_enabled=bool(me.get("totp_enabled")),
        csrf_token=_get_csrf(),
        zones=config.describe_zones(),
        max_upload_mb=config.MAX_UPLOAD_MB,
        key_fp=security.key_fingerprint(),
        backup_key_fp=security.backup_key_fingerprint(),
        db_engine="PostgreSQL" if config.is_postgres() else "SQLite",
        db_mode="MVCC" if config.is_postgres() else "WAL",
        db_file_label="postgresql://..." if config.is_postgres() else "ransomguard.db",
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
    s["backup_key_fingerprint"] = security.backup_key_fingerprint()
    s["encrypt_backup"] = config.ENCRYPT_BACKUP
    s["manifest_valid"] = manifest_valid
    s["audit_chain_valid"] = audit_ok
    s["audit_entries"] = audit_count
    s["audit_reason"] = audit_msg
    s["db"] = db.db_stats()
    s["current_user"] = session.get("user")
    s["current_role"] = session.get("role")
    s["total_protected_files"] = len(files)
    s["total_uploads"] = sum(1 for r in files.values() if r.get("kind") == "upload")
    s["total_canaries"] = sum(1 for r in files.values() if r.get("kind") == "canary")
    return jsonify(s)


@app.route("/api/mode", methods=["POST"])
@login_required
@admin_required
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
@admin_required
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
        f"Audit manual: DATA {res['data_percent']:.1f}%, BACKUP {res['backup_percent']:.1f}% "
        f"(ENC {res['backup_encrypted_count']}/{res['total']}), Manifest HMAC {'VALID' if res['manifest_valid'] else 'INVALID'}",
        actor=session["user"],
    )
    return jsonify(res)


@app.route("/api/db/snapshot", methods=["POST"])
@login_required
@admin_required
@csrf_required
def api_db_snapshot():
    snap = db.snapshot_db()
    state.add_event("info", f"Snapshot SQLite dibuat di vault backup: {snap.name}", actor=session["user"])
    return jsonify({"snapshot": snap.name, "path": str(snap)})


# ---------------------------------------------------------------------------
# Multi-Node Linux Poller Registry
# ---------------------------------------------------------------------------
@app.route("/api/nodes", methods=["GET"])
@login_required
def api_nodes():
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM nodes ORDER BY last_seen DESC").fetchall()
    return jsonify({"nodes": [dict(r) for r in rows]})


# ---------------------------------------------------------------------------
# Folder Virtual Brankas File
# ---------------------------------------------------------------------------
@app.route("/api/folders", methods=["GET"])
@login_required
def api_folders_list():
    with db.connect() as conn:
        rows = conn.execute("SELECT name, created_at, created_by FROM folders ORDER BY name ASC").fetchall()
    return jsonify({"folders": [dict(r) for r in rows]})


@app.route("/api/folders", methods=["POST"])
@login_required
@admin_required
@csrf_required
def api_folders_create():
    name = (request.get_json(silent=True) or {}).get("name", "").strip()
    name = security.sanitize_original_filename(name)[:40]
    if not name:
        return jsonify({"error": "Nama folder tidak valid."}), 400
    with db.connect() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO folders(name, created_at, created_by) VALUES (?, ?, ?)",
            (name, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), session["user"]),
        )
    state.add_event("info", f"Folder virtual '{name}' dibuat", actor=session["user"])
    return jsonify({"name": name}), 201


@app.route("/api/folders/<name>", methods=["DELETE"])
@login_required
@admin_required
@csrf_required
def api_folders_delete(name: str):
    if name in ("Umum", "Dokumen", "Gambar", "Arsip"):
        return jsonify({"error": "Folder bawaan tidak dapat dihapus."}), 400
    with db.connect() as conn:
        conn.execute("UPDATE files SET folder = 'Umum' WHERE folder = ?", (name,))
        conn.execute("DELETE FROM folders WHERE name = ?", (name,))
    state.add_event("info", f"Folder '{name}' dihapus (file dipindah ke 'Umum')", actor=session["user"])
    return jsonify({"deleted": name})


# ---------------------------------------------------------------------------
# Sistem Upload Universal + Folder Virtual + Versioning + Encrypted Vault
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
        data_ok, data_msg = security.verify_file_record(rec, config.DATA_DIR / rel, is_backup=False)
        bak_ok, bak_msg = security.verify_file_record(rec, config.BACKUP_DIR / rel, is_backup=True)
        mime = rec.get("mime_type") or "application/octet-stream"
        uploads.append(
            {
                "file_id": rec.get("file_id"),
                "original_name": rec.get("original_name"),
                "folder": rec.get("folder", "Umum"),
                "version": rec.get("version", 1),
                "is_risky": bool(rec.get("is_risky", False)),
                "encrypted_backup": bool(rec.get("encrypted_backup", False)),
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


@app.route("/api/files/<file_id>/versions", methods=["GET"])
@login_required
def api_file_versions(file_id: str):
    _, rec = _find_upload_by_id(file_id)
    if not rec:
        return jsonify({"error": "File tidak ditemukan."}), 404
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT version, size, sha256, file_hmac, uploaded_by, uploaded_at "
            "FROM file_versions WHERE original_name = ? AND folder = ? ORDER BY version DESC",
            (rec["original_name"], rec.get("folder", "Umum")),
        ).fetchall()
    return jsonify({"versions": [dict(r) for r in rows]})


@app.route("/api/upload", methods=["POST"])
@login_required
@admin_required
@csrf_required
def api_upload():
    incoming = request.files.getlist("files")
    if not incoming and "file" in request.files:
        incoming = [request.files["file"]]
    if not incoming:
        return jsonify({"error": "Tidak ada file yang dipilih."}), 400

    folder = (request.form.get("folder") or "Umum").strip()
    folder = security.sanitize_original_filename(folder)[:40] or "Umum"
    with db.connect() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO folders(name, created_at, created_by) VALUES (?, ?, ?)",
            (folder, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), session["user"]),
        )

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
        if config.UPLOAD_DIR.resolve() not in dest.parents:
            return jsonify({"error": "Path upload tidak sah."}), 400

        with db.connect() as conn:
            row_ver = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM file_versions WHERE original_name = ? AND folder = ?",
                (orig_name, folder),
            ).fetchone()
            next_ver = int(row_ver["v"]) + 1 if row_ver else 1

        tmp_dest = config.STATE_DIR / f".upload_{file_id}.tmp"
        fobj.save(str(tmp_dest))
        try:
            incoming_size = tmp_dest.stat().st_size
            quota_ok, used_b, limit_b = enterprise.check_storage_quota(incoming_size)
            if not quota_ok:
                _METRICS["uploads_blocked"] += 1
                return jsonify({"error": f"Kuota penyimpanan penuh ({used_b // 1048576}/{limit_b // 1048576} MB)."}), 507

            # Scan ClamAV (fail-closed bila RANSOMGUARD_CLAMAV_HOST diaktifkan)
            clean, scan_msg = enterprise.scan_clamav(tmp_dest)
            if not clean:
                _METRICS["uploads_blocked"] += 1
                state.add_event("deteksi", f"Upload DITOLAK ClamAV: {orig_name} — {scan_msg}", filename=orig_name, actor=session["user"])
                return jsonify({"error": f"File ditolak oleh antivirus: {scan_msg}"}), 422

            header_mime = (fobj.mimetype or "").strip() or mimetypes.guess_type(orig_name)[0] or "application/octet-stream"
            mime_type = enterprise.sniff_mime(tmp_dest, fallback=header_mime)
            _, is_enc = responder.backup_single_file(rel_path, tmp_dest)
            record = security.build_file_record(
                rel_path,
                tmp_dest,
                kind="upload",
                original_name=orig_name,
                folder=folder,
                version=next_ver,
                encrypted_backup=is_enc,
                file_id=file_id,
                mime_type=mime_type,
                uploaded_by=session["user"],
            )
            security.upsert_manifest_file(record)
            config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            os.replace(tmp_dest, dest)
            _METRICS["uploads_ok"] += 1
        finally:
            if tmp_dest.exists():
                try:
                    tmp_dest.unlink()
                except OSError:
                    pass

        risky_tag = " [EKSTENSI BERISIKO]" if record["is_risky"] else ""
        state.add_event(
            "info",
            f"Upload v{next_ver} [{folder}]: {orig_name}{risky_tag} ({record['size']} B) | "
            f"vault {'terenkripsi' if is_enc else 'RO'} OK",
            filename=orig_name,
            actor=session["user"],
        )
        uploaded.append(
            {
                "file_id": file_id,
                "original_name": orig_name,
                "folder": folder,
                "version": next_ver,
                "is_risky": record["is_risky"],
                "encrypted_backup": is_enc,
                "size": record["size"],
                "mime_type": mime_type,
                "sha256": record["sha256"],
                "file_hmac": record["file_hmac"],
            }
        )

    if not uploaded:
        return jsonify({"error": "Tidak ada file valid yang diunggah."}), 400
    return jsonify({"uploaded": uploaded, "count": len(uploaded)}), 201


@app.route("/api/files/<file_id>/share", methods=["POST"])
@login_required
@csrf_required
def api_file_share(file_id: str):
    _, rec = _find_upload_by_id(file_id)
    if not rec:
        return jsonify({"error": "File tidak ditemukan."}), 404
    token, exp = enterprise.create_signed_download_token(file_id)
    return jsonify({"url": f"/api/files/{file_id}/download?token={token}", "expires_at": exp})


@app.route("/api/files/<file_id>/download", methods=["GET"])
def api_file_download(file_id: str):
    tok = (request.args.get("token") or "").strip()
    if tok:
        tok_ok, tok_msg = enterprise.verify_signed_download_token(file_id, tok)
        if not tok_ok:
            return jsonify({"error": tok_msg}), 403
        actor = "signed-link"
    else:
        if not session.get("user") or not auth.touch_session(session.get("sid")):
            return jsonify({"error": "Autentikasi diperlukan."}), 401
        actor = session["user"]

    rel, rec = _find_upload_by_id(file_id)
    if not rel or not rec:
        abort(404)
    security.append_audit("info", f"Download berkas: {rec.get('original_name')}", filename=rec.get("original_name"), actor=actor)
    path = (config.DATA_DIR / rel).resolve()
    ok, reason = security.verify_file_record(rec, path, is_backup=False)
    if ok:
        return send_file(
            path,
            as_attachment=True,
            download_name=rec.get("original_name") or path.name,
            mimetype="application/octet-stream",
        )
    bak = (config.BACKUP_DIR / rel).resolve()
    bak_ok, bak_reason = security.verify_file_record(rec, bak, is_backup=True)
    if not bak_ok:
        return jsonify({"error": f"Integritas gagal (DATA: {reason}, BACKUP: {bak_reason})."}), 409
    plaintext, _ = security.read_backup_bytes(bak)
    return send_file(
        BytesIO(plaintext),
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
    ok, _ = security.verify_file_record(rec, path, is_backup=False)
    if ok:
        return send_file(path, as_attachment=False, mimetype=mime)
    bak = (config.BACKUP_DIR / rel).resolve()
    bak_ok, _ = security.verify_file_record(rec, bak, is_backup=True)
    if not bak_ok:
        abort(409)
    plaintext, _ = security.read_backup_bytes(bak)
    return send_file(BytesIO(plaintext), as_attachment=False, mimetype=mime)


@app.route("/api/files/<file_id>", methods=["DELETE"])
@login_required
@admin_required
@csrf_required
def api_file_delete(file_id: str):
    rel, rec = _find_upload_by_id(file_id)
    if not rel or not rec:
        return jsonify({"error": "File tidak ditemukan."}), 404
    responder.delete_from_vault_and_data(rel)
    state.add_event(
        "info",
        f"File dihapus dari DATA_DIR & vault terenkripsi: {rec.get('original_name')}",
        filename=rec.get("original_name"),
        actor=session["user"],
    )
    return jsonify({"deleted": file_id})


# ---------------------------------------------------------------------------
# Manajemen User / RBAC / Sesi / 2FA TOTP
# ---------------------------------------------------------------------------
@app.route("/api/users", methods=["GET"])
@login_required
@admin_required
def api_users_list():
    return jsonify({"users": auth.list_users()})


@app.route("/api/users", methods=["POST"])
@login_required
@admin_required
@csrf_required
def api_users_create():
    data = request.get_json(silent=True) or {}
    try:
        auth.create_user(data.get("username", ""), data.get("password", ""), data.get("role", "viewer"), actor=session["user"])
        return jsonify({"ok": True}), 201
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/users/<username>", methods=["DELETE"])
@login_required
@admin_required
@csrf_required
def api_users_delete(username: str):
    try:
        auth.delete_user(username, actor=session["user"])
        return jsonify({"deleted": username})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/users/password", methods=["POST"])
@login_required
@csrf_required
def api_users_password():
    data = request.get_json(silent=True) or {}
    cur_pw = data.get("current_password", "")
    new_pw = data.get("new_password", "")
    ok, msg, _ = auth.verify_credentials(session["user"], cur_pw, request.remote_addr or "local", totp_code="")
    # Abaikan kebutuhan totp saat ganti password bila sudah login sesi valid
    if not ok and msg != "Kode 2FA TOTP 6 digit diperlukan.":
        return jsonify({"error": "Password saat ini salah."}), 400
    try:
        auth.set_password(session["user"], new_pw, actor=session["user"])
        return jsonify({"ok": True})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/sessions", methods=["GET"])
@login_required
@admin_required
def api_sessions_list():
    return jsonify({"sessions": auth.list_sessions(), "current_sid": session.get("sid")})


@app.route("/api/sessions/<sid>", methods=["DELETE"])
@login_required
@admin_required
@csrf_required
def api_sessions_revoke(sid: str):
    auth.revoke_session(sid, actor=session["user"])
    return jsonify({"revoked": sid})


@app.route("/api/totp/setup", methods=["POST"])
@login_required
@csrf_required
def api_totp_setup():
    secret, uri = auth.setup_totp(session["user"])
    return jsonify({"secret": secret, "otpauth_uri": uri})


@app.route("/api/totp/enable", methods=["POST"])
@login_required
@csrf_required
def api_totp_enable():
    code = (request.get_json(silent=True) or {}).get("code", "")
    if auth.enable_totp(session["user"], code):
        return jsonify({"enabled": True})
    return jsonify({"error": "Kode TOTP 6 digit tidak valid."}), 400


@app.route("/api/totp/disable", methods=["POST"])
@login_required
@csrf_required
def api_totp_disable():
    auth.disable_totp(session["user"])
    return jsonify({"enabled": False})


# ---------------------------------------------------------------------------
# Endpoint Server-to-Server Multi-Node Linux Poller (HMAC-SHA256 + Anti-Replay)
# ---------------------------------------------------------------------------
@app.route("/api/agent/heartbeat", methods=["POST"])
@hmac_agent_required
def api_agent_heartbeat():
    data = request.get_json(silent=True) or {}
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host = str(data.get("host", "unknown"))[:64]
    node_id = str(data.get("node_id") or host)[:64]
    mode = str(data.get("mode", "polling"))[:48]
    m_valid = bool(data.get("manifest_valid", True))
    a_valid = bool(data.get("audit_chain_valid", True))
    data_pct = float(data["data_percent"]) if data.get("data_percent") is not None else None
    bak_pct = float(data["backup_percent"]) if data.get("backup_percent") is not None else None
    bak_enc = bool(data.get("backup_encrypted", True))
    issue_count = int(data.get("issue_count", 0))
    fp = str(data.get("key_fingerprint", ""))[:32]

    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO nodes(
                node_id, hostname, ip, mode, last_seen, manifest_valid,
                audit_chain_valid, data_percent, backup_percent,
                backup_encrypted, issue_count, key_fingerprint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                hostname=excluded.hostname,
                ip=excluded.ip,
                mode=excluded.mode,
                last_seen=excluded.last_seen,
                manifest_valid=excluded.manifest_valid,
                audit_chain_valid=excluded.audit_chain_valid,
                data_percent=excluded.data_percent,
                backup_percent=excluded.backup_percent,
                backup_encrypted=excluded.backup_encrypted,
                issue_count=excluded.issue_count,
                key_fingerprint=excluded.key_fingerprint
            """,
            (node_id, host, request.remote_addr or "", mode, now, int(m_valid), int(a_valid), data_pct, bak_pct, int(bak_enc), issue_count, fp),
        )

    cur = state.read_state()
    cur["poller_last_seen"] = now
    cur["poller_mode"] = mode
    cur["poller_host"] = host
    cur["manifest_valid"] = m_valid
    cur["audit_chain_valid"] = a_valid
    if data_pct is not None:
        cur["integrity_percent"] = data_pct
    if bak_pct is not None:
        cur["backup_integrity_percent"] = bak_pct
    cur["hmac_ok"] = bool(m_valid and a_valid and issue_count == 0)
    state.write_state(cur)
    return jsonify({"ok": True, "node_id": node_id})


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
