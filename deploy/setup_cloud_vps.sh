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

echo "=== 3. Generating Secure Production .env ==="
if [ ! -f .env ]; then
  SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n/+=' | head -c 50)
  DB_PASS=$(openssl rand -hex 20)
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
GEMINI_API_KEY=REPLACE_WITH_YOUR_GEMINI_KEY
CORS_ALLOWED_ORIGINS=https://${DOMAIN}
CSRF_TRUSTED_ORIGINS=https://${DOMAIN}
SECURE_SSL_REDIRECT=True
NMAP_PATH=/usr/bin/nmap
NIKTO_PATH=/usr/local/bin/nikto
SCAN_TIMEOUT_QUICK=300
SCAN_TIMEOUT_STANDARD=900
SCAN_TIMEOUT_COMPREHENSIVE=3600
EOF
  chmod 600 .env
  echo "Created secure .env (please set GEMINI_API_KEY in .env)"
fi

echo "=== 4. Issuing Let's Encrypt TLS Certificate ==="
certbot certonly --standalone -d "${DOMAIN}" --non-interactive --agree-tos -m "${EMAIL}" || true

echo "=== 5. Updating Nginx server_name ==="
sed -i "s/shieldhub\.example\.com/${DOMAIN}/g" deploy/nginx/shieldhub.conf

echo "=== 6. Starting ShieldHub Stack ==="
docker compose up -d --build

echo "=== 7. Creating Platform Admin ==="
docker compose exec -T web python manage.py create_platform_admin --email "${EMAIL}"

echo "Deployment complete. Run: bash deploy/verify_production.sh ${DOMAIN}"
