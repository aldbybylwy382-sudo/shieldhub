from django.core.exceptions import ImproperlyConfigured
from .base import *

DEBUG = False

# Enforce critical production environment variables
if not SECRET_KEY or SECRET_KEY.startswith('django-insecure') or len(SECRET_KEY) < 32:
    raise ImproperlyConfigured(
        'Production requires a strong SECRET_KEY (32+ chars, non-insecure) in environment.'
    )

ALLOWED_HOSTS = [h.strip() for h in config('ALLOWED_HOSTS', default='').split(',') if h.strip()]
if not ALLOWED_HOSTS:
    raise ImproperlyConfigured('ALLOWED_HOSTS must be configured in production.')

if not DATABASES['default'].get('PASSWORD'):
    raise ImproperlyConfigured('DB_PASSWORD must be configured in production.')

CSRF_TRUSTED_ORIGINS = [
    o.strip() for o in config('CSRF_TRUSTED_ORIGINS', default='').split(',') if o.strip()
]

# Reverse-proxy HTTPS & Security headers
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SECURE_BROWSER_XSS_FILTER = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_SSL_REDIRECT = config('SECURE_SSL_REDIRECT', default=True, cast=bool)
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True

# Email backend for production
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'

# Ensure log directory exists (defaults to /var/log/shieldhub in Linux/Docker, falls back to BASE_DIR/logs)
_default_log_dir = BASE_DIR / 'logs' if os.name == 'nt' else Path('/var/log/shieldhub')
LOG_DIR = Path(config('LOG_DIR', default=str(_default_log_dir)))
try:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    LOG_DIR = BASE_DIR / 'logs'
    LOG_DIR.mkdir(parents=True, exist_ok=True)

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'json': {
            'format': '{"time": "%(asctime)s", "level": "%(levelname)s", "module": "%(module)s", "message": "%(message)s"}',
        },
    },
    'handlers': {
        'file': {
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': str(LOG_DIR / 'django.log'),
            'maxBytes': 10 * 1024 * 1024,
            'backupCount': 5,
            'formatter': 'json',
        },
        'console': {'class': 'logging.StreamHandler'},
    },
    'root': {'handlers': ['file', 'console'], 'level': 'WARNING'},
    'loggers': {
        'apps.scanner': {'handlers': ['file', 'console'], 'level': 'INFO', 'propagate': False},
        'apps.audit': {'handlers': ['file', 'console'], 'level': 'INFO', 'propagate': False},
    },
}
