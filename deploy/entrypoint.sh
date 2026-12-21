#!/bin/sh
set -e

echo "Waiting for PostgreSQL..."
until pg_isready -h "${DB_HOST:-db}" -p "${DB_PORT:-5432}" -U "${DB_USER:-shieldhub_user}"; do
  sleep 2
done

if [ "${1}" = "gunicorn" ]; then
  python manage.py migrate --noinput
  python manage.py create_default_plans
  python manage.py collectstatic --noinput
fi

exec "$@"
