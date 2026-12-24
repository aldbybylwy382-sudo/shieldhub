"""
ShieldHub — Free Cloud Hosting Settings (Render.com / Hugging Face Spaces / Railway)
Runs 24/7 over HTTPS without requiring a local PC, Redis, or paid database.
Uses PostgreSQL automatically if DATABASE_URL is set, otherwise SQLite WAL.
"""
import os
from .base import *

DEBUG = config('DEBUG', default=False, cast=bool)
SECRET_KEY = config('SECRET_KEY', default='change-me-in-render-env-auto-generated')

ALLOWED_HOSTS = [
    'localhost',
    '127.0.0.1',
    '.onrender.com',
    '.hf.space',
    '.railway.app',
    '.pythonanywhere.com',
    '.trycloudflare.com',
]
render_host = os.environ.get('RENDER_EXTERNAL_HOSTNAME')
if render_host and render_host not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append(render_host)

CSRF_TRUSTED_ORIGINS = [
    'https://*.onrender.com',
    'https://*.hf.space',
    'https://*.railway.app',
    'https://*.pythonanywhere.com',
    'https://*.trycloudflare.com',
]
if render_host:
    CSRF_TRUSTED_ORIGINS.append(f'https://{render_host}')

SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
X_FRAME_OPTIONS = 'DENY'

# Database: use PostgreSQL via DATABASE_URL if provided, else SQLite WAL
db_url = os.environ.get('DATABASE_URL', '').strip()
if db_url and db_url.startswith(('postgres://', 'postgresql://')):
    import urllib.parse as _up
    u = _up.urlparse(db_url)
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': u.path.lstrip('/'),
            'USER': u.username or '',
            'PASSWORD': u.password or '',
            'HOST': u.hostname or 'localhost',
            'PORT': str(u.port or 5432),
            'CONN_MAX_AGE': 60,
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
            'OPTIONS': {'timeout': 20},
        }
    }

# Static files via WhiteNoise (no manifest hash crashes)
STATICFILES_STORAGE = 'whitenoise.storage.CompressedStaticFilesStorage'

# Run scan tasks synchronously when no external Redis broker is configured
CELERY_TASK_ALWAYS_EAGER = config('CELERY_EAGER', default=True, cast=bool)
CELERY_TASK_EAGER_PROPAGATES = True

EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'
