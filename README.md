```
     |\      _,,,---,,_
ZZZzz /,`.-'`'    -.  ;-;;,_
    |,4-  ) )-,_. ,\ (  `'-'
   '---''(_/--'  `-'\_)  
```
# PulseGuard

PulseGuard is a new wearable health system: a watch that measures heart rate, temperature, steps and SpO2, among other things, and sends that data on through an API. This repository holds the open-source PulseGuard health tracker website that goes with the watch. It's a Flask/SQLite health-data dashboard with a browser interface and an API for device readings, plus charts, three daily quests, optional friend/XP leaderboards, caregiver sharing and an admin interface.

There's more about the project at [pulseguard-technologies.nl](https://www.pulseguard-technologies.nl/), and you can try the live dashboard [here](https://dashboard.pulseguard-technologies.nl/home).

> Health information and alerts are informational, not medical advice or diagnosis.

[![License](https://img.shields.io/github/license/kiikomori/pulseguard-web)](LICENSE)
![Status](https://img.shields.io/badge/status-active-brightgreen)
![Contributions](https://img.shields.io/badge/Contributions-Team%20Members%20Only-blue)
![Open Source](https://img.shields.io/badge/Open%20Source-Yes-blue)

## Run locally

1. Install Python 3 and create a virtual environment.
2. Install dependencies: `python -m pip install -r requirements.txt`
3. Set a unique `SECRET_KEY` in your environment and choose a database path with `HEALTH_QUEST_DB` (or use the local default). Keep the key: it also protects stored SMTP credentials.
4. For a new database, set `INITIAL_ADMIN_PASSWORD` to a strong password before startup. Don't use the demo password for a public deployment.
5. Run `python app.py` and open <http://127.0.0.1:5000>.

### Quick demo on Windows

[start_local.bat](start_local.bat) spins up a disposable local demo database so you can try the site on your own machine:

- **1** – Demo database, keep existing data.
- **2** – Demo database with reset. This deletes the local demo database.

Don't point it at production. The local development server isn't meant to serve public traffic.

#### Demo accounts (local demo database only)

```
username      password

admin         / admin demo password (set a new password after logging in)
demo          / rustig ademen bij de zee
dr.jansen     / zorgvuldig meekijken bij anne
```

## Production / upgrading

The WSGI entry point is `app:app`. Behind Nginx, use Gunicorn, HTTPS and a private SQLite database path outside the repository. Install dependencies into the same virtual environment the service uses; email features in particular need `cryptography`. Keep `SECRET_KEY` stable, set `COOKIE_SECURE=true` when using HTTPS, and restrict any proxy-trust setting to a trusted reverse proxy. Follow [MIGRATION_v2.md](MIGRATION_v2.md) when upgrading a Health Quest database and [EMAIL_SETUP_v3.md](EMAIL_SETUP_v3.md) when enabling signup/verification mail.

Back up the real SQLite database before updating, and test migrations against a copy of it first. Startup migrations are not a replacement for backups. Never commit database files, API keys, `.env`, `.pulseguard_secret_key` or SMTP passwords. After a restart, confirm the service is still running; both domains may share that service and database but have separate browser sessions.

## Main features

- Account signup, login, settings and email verification; SMTP settings and test mail from the admin interface.
- Human check-ins and API/device entries, trends, history, exports and personal goals.
- Three daily quests, long-term milestones and XP. Badges are intentionally not included.
- Friend requests and leaderboards expose XP without granting access to health records. Caregiver sharing is a separate, explicitly granted feature.
- Admin controls for quests, milestones and demo-account management.
- API documentation and request examples in [static/docs/API.html](static/docs/API.html) and on the `/api` page.

## Project layout

| Path | What's in it |
| --- | --- |
| `app.py` | Flask/Gunicorn entry point |
| `pulseguard/` | Application, APIs, database migrations, security, health logic and mailer |
| `static/` and `templates/` | Frontend and API documentation |
| `scripts/` | Local demo setup/reset scripts |
| `requirements.txt` | Python dependencies |

## Licence and credit

Copyright 2026 PulseGuard Technologies. Originally developed by the PulseGuard Team.

The repository's original code and documentation are offered under the [Apache License, Version 2.0](LICENSE), subject to the rights of the actual copyright holders. Commercial and non-commercial redistribution are permitted, provided recipients receive the licence and the required copyright/attribution notices are preserved, including [NOTICE](NOTICE) where applicable. The standard Apache licence does not require a visible credit on every hosted website or for private use; if that is essential, get legal advice about a separate licensing arrangement rather than claiming Apache-2.0 requires it.

Bundled Atkinson Hyperlegible fonts have their own OFL notices under `static/fonts/`; keep both `OFL-atkinson-hyperlegible-mono.txt` and `OFL-atkinson-hyperlegible-next.txt`. The settings gear in `static/js/core.js` credits Lucide; its ISC notice is kept in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). The PulseGuard logos/images may have separate ownership or usage rights: confirm permission before releasing them under any licence. Confirm the copyright holder name in NOTICE before publication.

Licence terms:
- Apache Software Foundation, Apache License 2.0: <https://www.apache.org/licenses/LICENSE-2.0.html>
- Open Source Initiative, Apache License 2.0: <https://opensource.org/license/apache-2-0>

---

<sub>info@pulseguard-technologies.nl</sub>
