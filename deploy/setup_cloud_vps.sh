#!/bin/bash
# ShieldHub — Cloud Linux VPS Bootstrap Script (Ubuntu 22.04 / 24.04)
# Usage: sudo bash deploy/setup_cloud_vps.sh <DOMAIN> <ADMIN_EMAIL>
set -euo pipefail

DOMAIN="${1:?Usage: $0 <DOMAIN> <ADMIN_EMAIL>}"
EMAIL="${2:?Usage: $0 <DOMAIN> <ADMIN_EMAIL>}"

echo "=== 1. Installing Docker & Certbot ==="
apt-get update
apt-get install -y ca-certificates curl gnupg certbot openssl ufw

if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi

echo "=== 2. Configuring Firewall (22, 80, 443) ==="
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

echo "=== 3. Issuing Let's Encrypt TLS Certificate ==="
docker compose stop nginx 2>/dev/null || true
certbot certonly --standalone -d "${DOMAIN}" --non-interactive --agree-tos -m "${EMAIL}" || true

HAS_SSL="False"
if [ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
  HAS_SSL="True"
  echo "TLS certificate found for ${DOMAIN} — activating HTTPS Nginx configuration."
  cat > deploy/nginx/shieldhub.conf <<EOF
upstream shieldhub_app {
    server web:8000;
}

server {
    listen 80;
    server_name ${DOMAIN} www.${DOMAIN};
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl http2;
    server_name ${DOMAIN} www.${DOMAIN};

    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    client_max_body_size 20M;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;

    location /static/ {
        alias /app/staticfiles/;
        expires 30d;
        add_header Cache-Control "public, immutable";
    }

    location /media/ {
        alias /app/media/;
    }

    location / {
        proxy_pass http://shieldhub_app;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 120s;
    }
}
EOF
else
  echo "WARNING: TLS certificate not issued yet (check DNS A record for ${DOMAIN}). Starting in HTTP mode."
  sed -i "s/shieldhub\.example\.com/${DOMAIN}/g" deploy/nginx/shieldhub.conf
fi

echo "=== 4. Generating Secure Production .env ==="
if [ ! -f .env ]; then
  SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n/+=' | head -c 50)
  DB_PASS=$(openssl rand -hex 20)
  SCHEME="http"
  if [ "${HAS_SSL}" = "True" ]; then SCHEME="https"; fi
  cat > .env <<EOF
SECRET_KEY=${SECRET_KEY}
DEBUG=False
ALLOWED_HOSTS=${DOMAIN},www.${DOMAIN}
USE_POSTGRES=True
DB_NAME=shieldhub_db
DB_USER=shieldhub_user
DB_PASSWORD=${DB_PASS}
DB_HOST=db
DB_PORT=5432
REDIS_URL=redis://redis:6379/0
GEMINI_API_KEY=
CORS_ALLOWED_ORIGINS=${SCHEME}://${DOMAIN}
CSRF_TRUSTED_ORIGINS=${SCHEME}://${DOMAIN}
SECURE_SSL_REDIRECT=${HAS_SSL}
NMAP_PATH=/usr/bin/nmap
NIKTO_PATH=/usr/local/bin/nikto
SCAN_TIMEOUT_QUICK=300
SCAN_TIMEOUT_STANDARD=900
SCAN_TIMEOUT_COMPREHENSIVE=3600
EOF
  chmod 600 .env
  echo "Created secure .env"
fi

echo "=== 5. Starting ShieldHub Stack (PostgreSQL, Redis, Web, Celery Worker & Beat, Nginx) ==="
docker compose up -d --build

echo "=== 6. Creating Platform Admin ==="
docker compose exec -T web python manage.py create_platform_admin --email "${EMAIL}"

echo "=== 7. Installing Daily Automated Backup Cron ==="
CRON_CMD="0 2 * * * docker compose -f $(pwd)/docker-compose.yml exec -T web /app/deploy/backup.sh >> /var/log/shieldhub_backup.log 2>&1"
(crontab -l 2>/dev/null | grep -v "shieldhub_backup.log" || true; echo "${CRON_CMD}") | crontab -

echo "============================================================"
echo "ShieldHub is LIVE at: $( [ "${HAS_SSL}" = "True" ] && echo "https://${DOMAIN}" || echo "http://${DOMAIN}" )"
echo "Run verification: bash deploy/verify_production.sh ${DOMAIN}"
echo "============================================================"
