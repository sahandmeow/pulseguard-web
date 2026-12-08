"""Run daily via systemd timer; keeps short-lived records and audit retention bounded."""
import os
import sqlite3
from datetime import datetime, timedelta, timezone

db = os.environ.get("HEALTH_QUEST_DB") or os.environ.get("PULSEGUARD_DB")
if not db:
    raise SystemExit("HEALTH_QUEST_DB must point at the deployed database")
now = datetime.now(timezone.utc)
stamp = lambda dt: dt.isoformat(timespec="seconds")
with sqlite3.connect(db, timeout=15) as connection:
    connection.execute("PRAGMA busy_timeout=15000")
    connection.execute("DELETE FROM rate_limits WHERE window_start < ?",
                       ((now - timedelta(days=1)).timestamp(),))
    connection.execute("DELETE FROM email_challenges WHERE expires_at < ?", (stamp(now),))
    connection.execute("DELETE FROM notifications WHERE read_at IS NOT NULL AND created_at < ?",
                       (stamp(now - timedelta(days=90)),))
    connection.execute("DELETE FROM notifications WHERE created_at < ?",
                       (stamp(now - timedelta(days=180)),))
    connection.execute("UPDATE audit_log SET ip=NULL WHERE ip IS NOT NULL AND created_at < ?",
                       (stamp(now - timedelta(days=90)),))
    connection.execute("DELETE FROM audit_log WHERE datetime(created_at) < datetime(?)",
                       (stamp(now - timedelta(days=366)),))
    connection.execute("DELETE FROM readings WHERE created_at < ?",
                       (stamp(now - timedelta(days=730)),))
