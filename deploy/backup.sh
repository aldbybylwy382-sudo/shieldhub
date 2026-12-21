#!/bin/bash
# Automated daily backup script for ShieldHub PostgreSQL & media
set -euo pipefail

BACKUP_DIR="/app/backups"
RETENTION_DAYS=14
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

mkdir -p "$BACKUP_DIR"

echo "[ShieldHub Backup] Starting database backup at $TIMESTAMP..."
python /app/manage.py db_backup backup --file "$BACKUP_DIR/db_$TIMESTAMP.sql"

echo "[ShieldHub Backup] Archiving media reports..."
tar -czf "$BACKUP_DIR/media_$TIMESTAMP.tar.gz" -C /app media

echo "[ShieldHub Backup] Pruning backups older than $RETENTION_DAYS days..."
find "$BACKUP_DIR" -type f -mtime +$RETENTION_DAYS -delete

echo "[ShieldHub Backup] Completed successfully."
