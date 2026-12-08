# PulseGuard replacement: migrate from Health Quest

This package intentionally contains **no database and no secret key**. Back up the live database before deploying. Keep the existing server environment file, including `HEALTH_QUEST_DB`, `SECRET_KEY`, and `COOKIE_SECURE=true`. The application keeps the `app:app` Gunicorn entry point.

## Before deploying (SSH)

1. Stop the app: `sudo systemctl stop healthquest`.
2. Back up the live SQLite database **and any WAL files** while stopped; if available, use `sqlite3 /var/lib/healthquest/health_quest.db ".backup '/var/lib/healthquest/health_quest-before-pulseguard.db'"`. Keep this backup outside the Git repository.
3. Make a second copy of your current application code, or record the Git commit so you can roll back.
4. Extract this ZIP locally and copy its *contents* to your GitHub repository (not the outer ZIP). Do not upload any SQLite files, `.pulseguard_secret_key`, or server `.env` file.
5. On the server: `cd /opt/healthquest && git pull origin main && /opt/healthquest/.venv/bin/pip install -r requirements.txt`.
6. Start: `sudo systemctl start healthquest`. Wait a few seconds, then check `systemctl status healthquest --no-pager` and `journalctl -u healthquest -n 80 --no-pager`. Visit the site and test login **before** accepting live check-ins.

The migration adds missing columns and tables without dropping production accounts or entries. It supports older required columns in entries, notifications and long-term quests. It is intended to be idempotent, but it cannot be guaranteed against an unseen production schema: first try it on a **copy** of your production database if possible.

The original `admin` username is promoted to administrator in place: its password hash and ID are not replaced. Existing `demo_ava` and `demo_sam`, plus accounts that were *already* accepted friends with admin at first migration, are marked as demo accounts. Making a new admin friendship later does not automatically convert a normal account to demo. Only admin can reset demo passwords or delete/add their check-ins; demos cannot change their own password, delete their own entries or remove their admin friendship. A demo-password reset returns a temporary password once, but doesn't force the demo account to change it (only admin can do that).

The Caregiver Sharing feature remains separate from Friends. Friends and both leaderboards expose only names and XP, not health measurements. The global board is opt-in. There are **three** daily quests; badges are intentionally absent.

New routes: `/friends`, `/leaderboards`; existing Caregiver Sharing remains at `/sharing`.

To undo a failed deployment, stop the service, revert the application commit, restore the database backup **only if you explicitly want to discard changes since backup**, and restart. Never replace a newer production database silently.
