"""
ShieldHub — Zero-Downtime Online Backup & Restore Verification Script
Uses SQLite's native online backup API (safe while Waitress is serving live traffic),
archives generated reports, and verifies restore integrity via PRAGMA integrity_check.
"""
import argparse
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "db.sqlite3"
MEDIA_REPORTS = BASE_DIR / "media" / "reports"
BACKUP_ROOT = BASE_DIR.parent / "backups"


def run_backup(verify_restore: bool = True):
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_dir = BACKUP_ROOT / f"shieldhub_backup_{ts}"
    dest_dir.mkdir(parents=True, exist_ok=True)

    # 1. Online zero-downtime SQLite backup
    dst_db = dest_dir / "db.sqlite3"
    src_conn = sqlite3.connect(str(DB_PATH), timeout=20)
    dst_conn = sqlite3.connect(str(dst_db))
    with dst_conn:
        src_conn.backup(dst_conn)
    dst_conn.close()
    src_conn.close()

    # 2. Copy generated PDF/JSON reports if present
    reports_copied = 0
    if MEDIA_REPORTS.exists():
        dst_reports = dest_dir / "reports"
        shutil.copytree(MEDIA_REPORTS, dst_reports, dirs_exist_ok=True)
        reports_copied = sum(1 for _ in dst_reports.rglob("*") if _.is_file())

    # 3. Verify restore integrity on an isolated temp copy
    integrity = "skipped"
    if verify_restore:
        with tempfile.TemporaryDirectory() as tmp:
            restored = Path(tmp) / "restored.sqlite3"
            shutil.copy2(dst_db, restored)
            c = sqlite3.connect(str(restored))
            integrity = c.execute("PRAGMA integrity_check;").fetchone()[0]
            tables = c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table';").fetchone()[0]
            c.close()
            assert integrity == "ok", f"Restore integrity check failed: {integrity}"
            print(f"[RESTORE VERIFIED] integrity_check={integrity} | tables={tables}")

    print(f"[BACKUP OK] {dest_dir} | db={dst_db.stat().st_size:,} bytes | reports={reports_copied}")
    return dest_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-verify", action="store_true")
    args = parser.parse_args()
    run_backup(verify_restore=not args.no_verify)
