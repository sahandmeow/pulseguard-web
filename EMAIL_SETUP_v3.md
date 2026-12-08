# Email verification setup (PulseGuard v3)

This ZIP is an update to `src_v2.zip`, not the original unmodified `src (1).zip`. It contains **no production database, secret key, or SMTP password**. Back up the live SQLite DB with `.backup` before deploying. Keep the existing `HEALTH_QUEST_DB` and `SECRET_KEY` values, and keep `COOKIE_SECURE=true`. Do not commit any server secret or SQLite files.

1. Commit project files to your private repository; on the server pull, install dependencies with `/opt/healthquest/.venv/bin/pip install -r requirements.txt`, then `systemctl restart healthquest`. Check `journalctl -u healthquest -n 80 --no-pager`.
2. Sign in as your existing Health Quest **admin** account, then go to `/admin`. Under *Outgoing verification email*, set the SMTP server from your hosting panel (the example is `mail.pulseguard-technologies.nl`), port `465` for SSL or `587` for STARTTLS, and the **mailbox password** for `no-reply@pulseguard-technologies.nl`. The sender and login username are fixed to that address. The password is encrypted before storage and is never sent back to the browser. Leave it blank on subsequent saves to retain it.
3. Save, then send a test mail to an address you control. If it fails, check mailbox credentials, host, firewall/outbound SMTP access, SPF/DKIM/DMARC, and server logs (passwords are not logged). Do not use IMAP/POP settings for sending.
4. Sign up for a test account using a real email. Signup is **blocked until SMTP is configured**. Enter the emailed six-digit code within 10 minutes to create the account; five wrong attempts invalidate it.
5. Existing accounts keep their credentials and can still log in. Their email is not automatically verified. In Account, add and verify an email (requires the current password). Afterward, a code is required on a random 20% of successful password logins. If email delivery fails, no session is issued for challenged logins. Demo accounts retain admin-only password changes.

The SMTP credential is encrypted using a key derived from `SECRET_KEY`. **Do not rotate or lose `SECRET_KEY` without re-entering the mailbox password in Admin afterward.** Local tests cannot reach Vimexx; the real SMTP send must be tested on your server. Check sending limits with your mail host.

The login POST still contains a password in your *own browser's* DevTools; HTTPS encrypts it in transit. Codes and SMTP credentials must never be committed or pasted into GitHub.

Both `health.tobbert.com` and `dashboard.pulseguard-technologies.nl` can use the same database and verified addresses. Sessions remain separate per domain. Keep HTTPS enabled for both.
