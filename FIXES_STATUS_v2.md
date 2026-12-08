# Fix list results — uploaded GitHub snapshot (2026-11-24)

This release updates the **uploaded** thechallenge-webinterface-main project, not a live server or its real production database. Tests used a fresh and a representative legacy SQLite schema; no network SMTP or browser E2E test was possible.

## Implemented in the code
1. Login challenge stays binding on retry, including after five bad code attempts. A new code can replace it only after email was sent. Challenge remains probabilistic (20%) before the first challenge.
2. UTC calendar day for server-side totals, goals, plots, dates and exports.
3. Atomic exclusive-create secret-file fallback; deployment still needs an explicit **existing** SECRET_KEY.
5. Forgot/reset email with a six-digit code, generic forgot response, rate limits, session revocation, audit and best-effort confirmation. Demo account recovery stays admin-only.
6. Deleted account's audit IDs and IPs are redacted (safe against SQLite ID reuse); challenge and account limiter rows are removed.
7–8. Daily maintenance script/timer, expired challenges and abandoned signup PII cleanup, retention limits.
9. Friend requests and manual entry rate-limited; daily reward totals capped at 100,000 steps, 24 sleep hours, and 20 litres (raw data remains stored). Single-entry validation already capped steps/sleep/water.
10. API `/api/v1/entries` accepts optional per-account `client_id` and deduplicates it.
11. Combined history pages now paginate via a SQLite UNION ALL, 60 records per request.
12. Audit content immutable; deletion blocked for recent records, with guarded anonymisation/retention.
13. SMTP host allow-listed to PulseGuard mail host and `mail.zxcs.nl`. Confirm provider's actual host before using.
15–16. HTTPS HSTS raised and new admin bootstrap requires INITIAL_ADMIN_PASSWORD rather than journaling a generated one.
17–19. Transaction guards around limiter/watch auth; dashboard only locks writer when awards due; key last-used update throttled; indexes added.
21–28. Correct email newlines; `/verify` plus reset routes; bootstrap checks `is_admin`; boolean numeric inputs rejected; deleted-user email challenge handled; JS/CSS no-store; optional `?debugi18n=1` translation warning and friend notification templates; configurable PUBLIC_ORIGINS CSRF comparison.
29–30. `Cross-Origin-Resource-Policy: same-origin`, secure `__Host-session` cookie, optional public leaderboard alias (default username instead of real name).
31–34. One-time migrated-account consent gate, documented/implemented retention, startup insert-schema assertion and orphan counter, best-effort deletion confirmation email.

## Requires server configuration / verification
4. Set `TRUST_PROXY=1` **only with Nginx**; keep Gunicorn on its existing Unix socket; set Host, X-Forwarded-For, X-Forwarded-Proto as described in DEPLOY_FIXES_v2.md. Verify mobile-IP audit output. Code cannot configure the host's Nginx.
3. Set `SECRET_KEY` in the environment file using the currently deployed key value; do not rotate it accidentally or stored SMTP credentials will become undecryptable. `--preload` is optional with the atomic fallback and explicit env key.
7. Enable the included timer and verify it; retention will not happen automatically until enabled. Schedule independent daily SQLite `.backup`.
29. Hide Gunicorn/nginx Server headers in Nginx if needed. COEP was **not** enabled without testing all browser resources; it is not a direct vulnerability.
5/34. Confirmation mail is best-effort and not guaranteed delivery. For regulated use, add a delivery queue and legal/privacy review.

## Deliberate limitations / remaining work
14. Existence of a registered email is hidden behind the same generic signup response and warning mail, but timing differences in SMTP delivery could still leak existence. Full constant-time enumeration resistance requires asynchronous delivery.
18. SQLite still stores rate limits in the main database, and authenticated API requests still write bounded request logs. Separating the rate-limit database is a further performance improvement.
20. No retrofitted foreign keys: startup counts orphan rows and tests cover a representative account-isolation flow, **not** exhaustive coverage of every `/api/*` route.
27. Older existing free-text notifications remain in their original language. New friend notifications are translated from type+params; converting all historical notification kinds requires an additional migration.
32. Device readings older than 730 days are removed by the optional timer; choose a retention policy with an appropriate privacy/legal professional before production use.

Run tests: `python -m unittest discover -s tests -v` with Flask and cryptography installed. No live SQLite database, private keys or secrets were packaged.
