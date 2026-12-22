# RansomGuard — 4-Zone Honeypot Canary Vault & Auto-Recovery System

[English](README.md) · [Bahasa Indonesia](README.id.md)

RansomGuard is a **Purple Team (Build – Simulate – Defend)** endpoint ransomware defense platform designed for local labs, WSL Ubuntu, and Linux servers. It isolates application code, user uploads, read-only backups, and cryptographic keys into **four separate zones**, enforces **SHA-256 + HMAC-SHA256** verification backed by a **SQLite (WAL)** tamper-evident database, and automatically kills rogue processes before restoring all files (including uploaded files) from an isolated read-only vault.

> **Ethics & Safety Notice:** This project includes a strictly scoped attack simulator (`simulator/simulasi_ransom.py`) locked by a hard path guard to `DATA_DIR` only. It refuses to touch `BACKUP_DIR`, `STATE_DIR`, `SECRET_DIR`, or `APP_DIR`. Run all simulations strictly in isolated local/lab environments.

---

## Key Features

- **4-Zone Physical Isolation** — Application code (`APP_DIR`), monitored data/uploads (`DATA_DIR`), encrypted read-only backup vault (`BACKUP_DIR`), and SQLite database / secret keys (`STATE_DIR` / `SECRET_DIR`) never live in the same folder.
- **Encrypted Backup Vault (At-Rest)** — Every mirrored backup and upload in `BACKUP_DIR` is encrypted with **Fernet (AES-128-CBC + HMAC-SHA256)** using a dedicated `backup.key` (`0600`) and locked read-only (`0444`).
- **SQLite (WAL) Schema v2 + Snapshots** — Stores users, persistent login lockouts, active sessions, multi-node poller registry, virtual folders, file version history, protected manifests, audit hash-chains, and anti-replay nonces in `STATE_DIR/ransomguard.db` (`0600`) with automated read-only snapshots.
- **SHA-256 + HMAC-SHA256 Cryptographic Integrity** — Every file carries a SHA-256 digest, HMAC-SHA256 file signature, and signed `record_hmac`; the entire manifest carries `manifest_hmac`. Audit entries form a chained ledger (`prev_hash` → `entry_sha256` → `entry_hmac`).
- **Hardened Login, RBAC & Optional 2FA TOTP** — `scrypt` password hashing, persistent SQLite brute-force lockout, `admin` vs `viewer` RBAC, session revocation, optional RFC 6238 TOTP 2FA, HMAC-SHA256 CSRF tokens, `HttpOnly` + `SameSite=Lax` sessions, and strict CSP/security headers (zero external CDNs).
- **Universal File Upload Vault** — Upload **any file type** with drag-and-drop, XHR progress bar, virtual folders, automatic file versioning, risky-extension warning badges (`.exe`, `.sh`, `.php`, etc.), path-traversal sanitization, UUID internal storage, encrypted immutable backup (`0444`), safe image previews, and integrity-checked downloads.
- **Real-Time Watcher + Multi-Node Linux Poller** — Supports `inotify` and `PollingObserver`, plus standalone `agent/poller.py` with unique `node_id` registry, `--auto-restore`, and HMAC-signed HTTP heartbeats with nonce replay protection.
- **Multi-Channel Alerting & Production Deploy** — Supports Telegram, Discord/Slack Webhooks, and SMTP email; includes `gunicorn`, Nginx TLS config, `systemd` units, `pytest` suite, and GitHub Actions CI.

---

## Architecture (4 Isolated Zones)

```mermaid
flowchart LR
    subgraph Z1["Zone 1: APP_DIR (System Code)"]
        DASH["dashboard/app.py<br/>Login + Upload + API"]
        WATCH["agent/watcher.py<br/>Real-time Defender"]
        POLL["agent/poller.py<br/>Linux Integrity Poller"]
        SIM["simulator/simulasi_ransom.py<br/>Path-guarded Red Team"]
    end
    subgraph Z2["Zone 2: DATA_DIR (Monitored Files)"]
        UP["uploads/ (any file type)"]
        DUM["dummy documents & images"]
        CAN["4x canary traps (! _canary_*)"]
    end
    subgraph Z3["Zone 3: BACKUP_DIR (Isolated RO Vault)"]
        BAK["Immutable mirrors (chmod 0444)"]
    end
    subgraph Z4["Zone 4: STATE_DIR & SECRET_DIR (0700)"]
        DB["ransomguard.db (SQLite WAL, 0600)<br/>users · files · audit_logs · nonces"]
        KEY["hmac.key & flask.key (0600)"]
    end

    SIM -->|attacks| Z2
    WATCH -->|monitors| Z2
    WATCH -->|restores from| Z3
    DASH -->|saves + backups| Z2
    DASH -->|writes RO copy| Z3
    DASH <-->|SQLite + HMAC| Z4
    POLL -->|audits| Z2
    POLL -->|audits| Z3
    POLL -->|signed HMAC POST| DASH
```

| Zone | WSL / Non-Root Default | Linux Server (`install_linux.sh`) | Permissions |
|---|---|---|---|
| `APP_DIR` | `~/ransomguard` | `/opt/ransomguard` | Separate from data |
| `DATA_DIR` | `~/ransomguard-zones/files` | `/srv/ransomguard/files` | `0750` |
| `BACKUP_DIR` | `~/ransomguard-zones/vault-backup` | `/var/backups/ransomguard` | `0750`, files `0444` |
| `STATE_DIR` | `~/ransomguard-zones/system-state` | `/var/lib/ransomguard/state` | `0700`, DB `0600` |
| `SECRET_DIR` | `~/ransomguard-zones/secrets` | `/etc/ransomguard` | `0700`, keys `0600` |

---

## Quick Start

### 1. Install Dependencies

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Initialize 4 Zones, SQLite DB, HMAC Keys & Admin Account

```bash
python setup_target.py
```

The command prints the generated initial admin credentials (also stored safely in `SECRET_DIR/initial_admin.txt` with mode `0600`). Change the password immediately:

```bash
python -m shared.auth set-password admin 'YourStrongPassword!2026'
```

### 3. Run All Services

```bash
# Terminal 1 — Web Dashboard (http://127.0.0.1:5000)
python dashboard/app.py

# Terminal 2 — Real-Time Watcher Agent (--mode auto|inotify|polling)
python agent/watcher.py

# Terminal 3 — Linux Server Integrity Poller
python agent/poller.py --server http://127.0.0.1:5000 --interval 2.0

# Optional Terminal 4 — Red Team Attack Simulator (isolated to DATA_DIR)
python simulator/simulasi_ransom.py
```

### 4. Standalone Security Audit

```bash
python verify.py
```

Checks zone isolation, SQLite WAL stats, `manifest_hmac`, SHA-256 + HMAC-SHA256 for every file in both `DATA_DIR` and `BACKUP_DIR`, and the full chained `audit_logs` ledger.

---

## Docker Compose Production Deployment (PostgreSQL + Caddy Auto-HTTPS)

Deploy RansomGuard online with **non-root containers**, **isolated 4-zone volumes**, **PostgreSQL 16**, **Caddy automatic TLS 1.3**, and optional **ClamAV** malware scanning:

```bash
cp .env.docker.example .env
# Edit .env: set DOMAIN, POSTGRES_PASSWORD, RANSOMGUARD_ADMIN_PASS
docker compose up -d --build

# Optional: enable ClamAV INSTREAM malware scanning (~1.5 GB RAM)
# Also uncomment RANSOMGUARD_CLAMAV_HOST=clamav in .env
docker compose --profile clamav up -d --build
```

Built-in observability & dual-mode DB:
- **Dual-Mode Database**: Leave `DATABASE_URL` empty for **SQLite WAL** (local/WSL), or set `DATABASE_URL=postgresql://...` for **PostgreSQL**.
- **Health & Metrics**: `GET /healthz`, `GET /readyz`, and `GET /metrics` (Prometheus format, restricted to loopback/authenticated/HMAC agent).
- **Online Upload Hardening**: Magic-bytes MIME sniffing, storage quota (`RANSOMGUARD_MAX_TOTAL_MB`), sliding-window IP rate limiting, signed expiring download tokens (`POST /api/files/<id>/share`), and JSON structured logging (`RANSOMGUARD_LOG_JSON=1`).

## Linux Server Deployment (`systemd`)

Deploy cleanly on Ubuntu/Debian/RHEL servers with dedicated `ransomguard` system user and hardened `systemd` units (`dashboard`, `watcher`, and `poller`):

```bash
sudo bash deploy/install_linux.sh
```

Environment variables can be customized in `/etc/ransomguard/ransomguard.env` (see [deploy/ransomguard.env.example](deploy/ransomguard.env.example)):

- `RANSOMGUARD_DATA_DIR`, `RANSOMGUARD_BACKUP_DIR`, `RANSOMGUARD_STATE_DIR`, `RANSOMGUARD_SECRET_DIR`
- `RANSOMGUARD_SERVER_URL`, `RANSOMGUARD_POLLER_INTERVAL`
- `RANSOMGUARD_MAX_UPLOAD_MB` (default `50`)
- `RANSOMGUARD_COOKIE_SECURE=1` (enable when running behind HTTPS/TLS)
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (optional real-time Telegram alerts)

---

## API Security Summary

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/login` | GET, POST | CSRF HMAC | Operator sign-in (`scrypt` + lockout) |
| `/logout` | POST | Session + CSRF | Clear session & write audit log |
| `/api/state` | GET | Session | Live status, zones, DB stats, events |
| `/api/upload` | POST | Session + CSRF | Universal upload → vault RO → signed manifest |
| `/api/files` | GET | Session | List uploads + live SHA-256/HMAC status |
| `/api/files/<id>/download` | GET | Session | Verified download (`attachment`, `nosniff`) |
| `/api/files/<id>/preview` | GET | Session | Safe raster image preview (no SVG/HTML) |
| `/api/files/<id>` | DELETE | Session + CSRF | Delete from `DATA_DIR`, `BACKUP_DIR`, & SQLite |
| `/api/security/verify` | POST | Session + CSRF | Run full SHA-256 + HMAC + chain audit |
| `/api/command` | POST | Session + CSRF | Send `attack` / `respond` / `reset` command |
| `/api/agent/heartbeat` | POST | **HMAC-SHA256 + Nonce** | Linux poller heartbeat |
| `/api/agent/event` | POST | **HMAC-SHA256 + Nonce** | Linux poller anomaly alert |

---

## Project Structure

```
ransomguard/
├── agent/
│   ├── watcher.py          # Real-time defender (inotify / polling)
│   ├── poller.py           # Standalone Linux server integrity poller
│   ├── detector.py         # Canary + rate-based detection logic
│   ├── responder.py        # PID attribution, kill, RO vault recovery & verify
│   └── notifier.py         # Optional Telegram alerting
├── dashboard/
│   ├── app.py              # Hardened Flask API (auth, CSRF, HMAC, upload)
│   └── templates/
│       ├── login.html      # Split-panel secure login UI
│       └── index.html      # SOC command console UI
├── deploy/
│   ├── install_linux.sh    # Automated Linux systemd installer
│   ├── ransomguard-dashboard.service
│   ├── ransomguard-watcher.service
│   ├── ransomguard-poller.service
│   └── ransomguard.env.example
├── shared/
│   ├── config.py           # 4-zone isolation & env configuration
│   ├── db.py               # SQLite WAL database engine
│   ├── security.py         # SHA-256, HMAC-SHA256, audit chain, anti-replay
│   ├── auth.py             # User auth, scrypt hashing, brute-force lockout
│   └── state.py            # SQLite-backed runtime state & event helpers
├── simulator/
│   └── simulasi_ransom.py  # Safe Fernet simulator locked to DATA_DIR
├── setup_target.py         # Zone initializer & canary planter
├── verify.py               # Standalone cryptographic auditor
├── requirements.txt
├── README.md               # English documentation
└── README.id.md            # Indonesian documentation
```

---

## Automated Tests

```bash
pytest -v tests/
```

## Verification Snapshot

All 12 end-to-end security tests pass locally on WSL Ubuntu (Python 3.14, SQLite WAL):

- Unauthenticated access to `/` and `/api/state` rejected (`302` / `401`)
- Unsigned or replayed poller HMAC requests rejected (`401`)
- Valid login, CSRF enforcement (`403` without token), and security headers verified
- Universal upload (text + PNG with path-traversal payload sanitized) backed up read-only with zero false positives
- Live simulated attack stopped by PID attribution after 1 encrypted decoy file; **100%** of dummy, canary, and uploaded files recovered
- 1-byte tamper test immediately caught in `DATA_DIR` while `BACKUP_DIR` remained 100% intact
- Simulator hard path guard blocked access to `BACKUP_DIR`

## License

Dual-licensed under the Apache License 2.0 or the MIT License, at your option. See [LICENSE](LICENSE), [LICENSE-APACHE](LICENSE-APACHE), and [LICENSE-MIT](LICENSE-MIT).
