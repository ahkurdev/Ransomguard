FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Jakarta \
    RANSOMGUARD_DATA_DIR=/srv/ransomguard/files \
    RANSOMGUARD_UPLOAD_DIR=/srv/ransomguard/files/uploads \
    RANSOMGUARD_BACKUP_DIR=/var/backups/ransomguard \
    RANSOMGUARD_STATE_DIR=/var/lib/ransomguard/state \
    RANSOMGUARD_SECRET_DIR=/etc/ransomguard \
    RANSOMGUARD_LOG_JSON=1

RUN apt-get update && apt-get install -y --no-install-recommends tzdata \
    && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 ransomguard \
    && useradd -u 1000 -g ransomguard -m -s /usr/sbin/nologin ransomguard \
    && mkdir -p /opt/ransomguard /srv/ransomguard/files/uploads /var/backups/ransomguard /var/lib/ransomguard/state /etc/ransomguard \
    && chown -R ransomguard:ransomguard /srv/ransomguard /var/backups/ransomguard /var/lib/ransomguard /etc/ransomguard

WORKDIR /opt/ransomguard
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY --chown=ransomguard:ransomguard . .

USER ransomguard
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3)" || exit 1

CMD ["gunicorn", "-w", "2", "--threads", "4", "-b", "0.0.0.0:5000", "--access-logfile", "-", "--error-logfile", "-", "dashboard.app:app"]
