# ShieldHub — Developer & Cloud Deployment Guide

## 1. Local Development Setup
```bash
# 1. Create & activate virtual environment
python -m venv venv
# Windows: .\venv\Scripts\Activate.ps1
# Linux/Mac: source venv/bin/activate

# 2. Install Python dependencies
cd shieldhub
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env

# 4. Run migrations & seed default plans + demo/admin accounts
python manage.py migrate
python manage.py create_default_plans
python manage.py create_platform_admin --with-demo

# 5. Collect static files & run server
python manage.py collectstatic --noinput
python manage.py runserver
```

## 2. Production Cloud Hosting (Docker Compose + Nginx + HTTPS + PostgreSQL + Redis + Celery)

### Prerequisites on Cloud VM (Ubuntu 22.04/24.04)
- Docker & Docker Compose v2
- Domain name pointing to server IP (DNS A record)
- TLS certificate via Certbot / Let's Encrypt

### Deployment Steps
1. Copy `.env.example` to `.env` and set production values:
   - `DEBUG=False`
   - `SECRET_KEY=<strong-random-key>`
   - `ALLOWED_HOSTS=yourdomain.com`
   - `DB_NAME`, `DB_USER`, `DB_PASSWORD`
   - `GEMINI_API_KEY=<your-gemini-key>`
   - `CORS_ALLOWED_ORIGINS=https://yourdomain.com`
   - `CSRF_TRUSTED_ORIGINS=https://yourdomain.com`
2. Update `server_name` in `deploy/nginx/shieldhub.conf`.
3. Build and launch the full stack (Django + Gunicorn, PostgreSQL, Redis, Celery Worker with Nmap & Nikto installed inside container, Celery Beat, Nginx):
   ```bash
   docker compose up -d --build
   ```
4. Create Platform Admin:
   ```bash
   docker compose exec web python manage.py create_platform_admin --email admin@yourdomain.com --password <STRONG_PASSWORD>
   ```
5. Enable HTTPS via Certbot and uncomment the SSL block in `deploy/nginx/shieldhub.conf`.

## 3. Automated Backups & Restore
- **Manual Backup / Restore (via Django CLI):**
  ```bash
  python manage.py db_backup backup
  python manage.py db_backup restore --file backups/shieldhub_backup_YYYYMMDD_HHMMSS.sql
  ```
- **Automated Daily Cron (Production):**
  ```cron
  0 2 * * * docker compose -f /opt/shieldhub/docker-compose.yml exec -T web /app/deploy/backup.sh >> /var/log/shieldhub_backup.log 2>&1
  ```

## 4. Monitoring & Logs
- Application logs: `/var/log/shieldhub/django.log` (JSON structured in production)
- Celery Worker logs: `docker compose logs -f worker`
- API Documentation: `/api/docs/` (Swagger UI) and `/api/redoc/` (ReDoc)
