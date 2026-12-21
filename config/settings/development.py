from .base import *
import os

DEBUG = True
ALLOWED_HOSTS = [
    'localhost', '127.0.0.1', '0.0.0.0', 'testserver',
    '.trycloudflare.com', '.lhr.life', '.localhost.run',
    '.serveo.net', '.serveousercontent.com',
]
CSRF_TRUSTED_ORIGINS = [
    'http://localhost:8000',
    'http://127.0.0.1:8000',
    'https://*.trycloudflare.com',
    'https://*.lhr.life',
    'https://*.localhost.run',
    'https://*.serveo.net',
    'https://*.serveousercontent.com',
]
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

# Database: Use PostgreSQL if DB_ENGINE=postgres, otherwise SQLite for zero-friction local dev
if config('USE_POSTGRES', default=False, cast=bool):
    pass  # Keep PostgreSQL from base.py
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
            'OPTIONS': {
                'timeout': 20,
            },
        }
    }

# Celery: run eagerly in local dev when Redis is not available (override with CELERY_EAGER=False)
CELERY_TASK_ALWAYS_EAGER = config('CELERY_EAGER', default=True, cast=bool)
CELERY_TASK_EAGER_PROPAGATES = True

# Use console email in development
EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'

# Disable password complexity in dev
AUTH_PASSWORD_VALIDATORS = []

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'apps.scanner': {'handlers': ['console'], 'level': 'DEBUG', 'propagate': False},
        'apps.ai_engine': {'handlers': ['console'], 'level': 'DEBUG', 'propagate': False},
        'celery': {'handlers': ['console'], 'level': 'INFO', 'propagate': False},
    },
}
