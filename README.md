# PulseGuard

PulseGuard is a Flask/SQLite health-data dashboard with a browser interface and an API for device readings. It includes charts, three daily quests, optional friend/XP leaderboards, caregiver sharing, and an admin interface. Health information and alerts are informational, not medical advice or diagnosis.

## Run locally

1. Install Python 3 and create a virtual environment.
2. Install dependencies: `python -m pip install -r requirements.txt`.
3. Set a unique `SECRET_KEY` in your environment and choose a database path with `HEALTH_QUEST_DB` (or use the local default). Keep the key; it is also used to protect stored SMTP credentials.
4. For a new database, set `INITIAL_ADMIN_PASSWORD` to a strong password before startup; do not use the demo password for a public deployment.
5. Run `python app.py` and open `http://127.0.0.1:5000`.

On Windows, `start_local.bat` offers a disposable local demo database. **Its reset option deletes the local demo database.** Do not point it at production. The local development server is not intended to serve public traffic.

## Production / upgrading

The WSGI entry point is `app:app`. Behind Nginx, use Gunicorn, HTTPS and a private SQLite database path outside the repository. Install dependencies into the same virtual environment used by the service; in particular, email features need `cryptography`. Keep `SECRET_KEY` stable, set `COOKIE_SECURE=true` when using HTTPS, and restrict any proxy-trust setting to a trusted reverse proxy. Follow `MIGRATION_v2.md` when upgrading a Health Quest database and `EMAIL_SETUP_v3.md` when enabling signup/verification mail.

**Back up the real SQLite database before updating.** Test migrations against a *copy* of it first; do not commit database files, API keys, `.env`, `.pulseguard_secret_key` or SMTP passwords. Startup migrations should not be treated as a replacement for backups. Confirm that the service remains running after a restart; both domains may share that service/database but have separate browser sessions.

## Main features

- Account signup, login, settings and email verification; SMTP settings and test mail from the admin interface.
- Human check-ins and API/device entries, trends, history, exports, and personal goals.
- Three daily quests, long-term milestones and XP. Badges are intentionally not included.
- Friend requests and leaderboards expose XP without granting access to health records. Caregiver sharing is a separate, explicitly granted feature.
- Admin controls for quests, milestones and demo-account management.
- API documentation and request examples in `static/docs/API.html` and the `/api` page.

## Project layout

- `app.py` — Flask/Gunicorn entry point.
- `pulseguard/` — application, APIs, database migrations, security, health logic and mailer.
- `static/` and `templates/` — frontend and API documentation.
- `scripts/` — local demo setup/reset scripts.
- `requirements.txt` — Python dependencies.

## Licence and credit

The repository's original code and documentation are offered under **Apache License 2.0**, subject to the rights of the actual copyright holders. Commercial and non-commercial redistribution are permitted **provided recipients receive the licence and the required copyright/attribution notices are preserved**, including `NOTICE` where applicable. See `LICENSE` and `NOTICE`. The standard Apache licence does **not** require a visible credit on every hosted website or for private use; if that is essential, obtain legal advice about a separate licensing arrangement rather than claiming Apache-2.0 requires it.

Bundled Atkinson Hyperlegible fonts have their own OFL notices under `static/fonts/`; keep both `OFL-atkinson-hyperlegible-mono.txt` and `OFL-atkinson-hyperlegible-next.txt`. The settings gear in `static/js/core.js` credits Lucide; its ISC notice is retained in `THIRD_PARTY_NOTICES.txt`. The PulseGuard logos/images may have separate ownership or usage rights: confirm permission before releasing them under any licence. Confirm the copyright holder name in `NOTICE` before publication.

## Sources for licence terms

- Apache Software Foundation, Apache License 2.0: https://www.apache.org/licenses/LICENSE-2.0.html
- Open Source Initiative, Apache License 2.0: https://opensource.org/license/apache-2-0
