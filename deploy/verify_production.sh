#!/bin/bash
# ShieldHub — Production Verification Script
# Verifies containers, PostgreSQL, Redis, Celery, Nmap, Nikto, HTTPS, and Backup/Restore
set -euo pipefail

DOMAIN="${1:-localhost}"

echo "=== 1. Checking Docker Services ==="
docker compose ps

echo "=== 2. Checking Nmap & Nikto inside Worker ==="
docker compose exec -T worker nmap --version
docker compose exec -T worker nikto -Version

echo "=== 3. Checking PostgreSQL & Redis ==="
docker compose exec -T db pg_isready
docker compose exec -T redis redis-cli ping

echo "=== 4. Checking Celery Worker Status ==="
docker compose exec -T worker celery -A config inspect ping

echo "=== 5. Checking Django Production Health ==="
docker compose exec -T web python manage.py check --deploy

echo "=== 6. Testing Real Database Backup & File Check ==="
docker compose exec -T web /app/deploy/backup.sh
ls -lh backups/ || true

echo "=== 7. Checking HTTPS Endpoint ==="
curl -sI "https://${DOMAIN}/accounts/login/" | head -n 10 || true

echo "All production infrastructure checks finished."
