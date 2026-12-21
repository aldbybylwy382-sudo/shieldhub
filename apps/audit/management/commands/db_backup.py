"""
Management command to backup and restore the database cleanly (supports SQLite & PostgreSQL).
"""
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Backup or restore the ShieldHub database'

    def add_arguments(self, parser):
        parser.add_argument('action', choices=['backup', 'restore'])
        parser.add_argument('--file', help='Path to backup file (for restore or custom backup output)')

    def handle(self, *args, **options):
        action = options['action']
        db = settings.DATABASES['default']
        engine = db['ENGINE']
        backup_dir = Path(settings.BASE_DIR) / 'backups'
        backup_dir.mkdir(parents=True, exist_ok=True)

        if action == 'backup':
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            if 'sqlite3' in engine:
                src = Path(db['NAME'])
                if not src.exists():
                    raise CommandError(f"SQLite database not found at {src}")
                dest = Path(options['file']) if options['file'] else backup_dir / f"shieldhub_backup_{ts}.sqlite3"
                shutil.copy2(src, dest)
                self.stdout.write(self.style.SUCCESS(f"Backup created: {dest}"))
            else:
                dest = Path(options['file']) if options['file'] else backup_dir / f"shieldhub_backup_{ts}.sql"
                env = os.environ.copy()
                env['PGPASSWORD'] = str(db.get('PASSWORD', ''))
                cmd = [
                    'pg_dump',
                    '-h', str(db.get('HOST', 'localhost')),
                    '-p', str(db.get('PORT', '5432')),
                    '-U', str(db.get('USER', 'postgres')),
                    '-F', 'c',
                    '-f', str(dest),
                    str(db['NAME']),
                ]
                subprocess.run(cmd, env=env, check=True)
                self.stdout.write(self.style.SUCCESS(f"PostgreSQL backup created: {dest}"))

        elif action == 'restore':
            if not options['file']:
                raise CommandError("--file is required for restore")
            src = Path(options['file'])
            if not src.exists():
                raise CommandError(f"Backup file not found: {src}")

            if 'sqlite3' in engine:
                dest = Path(db['NAME'])
                shutil.copy2(src, dest)
                self.stdout.write(self.style.SUCCESS(f"SQLite database restored from {src}"))
            else:
                env = os.environ.copy()
                env['PGPASSWORD'] = str(db.get('PASSWORD', ''))
                cmd = [
                    'pg_restore',
                    '-h', str(db.get('HOST', 'localhost')),
                    '-p', str(db.get('PORT', '5432')),
                    '-U', str(db.get('USER', 'postgres')),
                    '-d', str(db['NAME']),
                    '--clean', '--if-exists',
                    str(src),
                ]
                subprocess.run(cmd, env=env, check=True)
                self.stdout.write(self.style.SUCCESS(f"PostgreSQL database restored from {src}"))
