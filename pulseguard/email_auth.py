"""Expiring, single-use email challenges. No plaintext codes or passwords stored."""
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from flask import jsonify

from .db import get_db, insert, utc_now, write_tx
from . import mailer
from .security import hash_token


def create(purpose, email, *, user_id=None, username=None, name=None, password_hash=None, language=None):
    db = get_db()
    if not mailer.configured(db):
        return jsonify(error="mail_not_configured"), 503
    token = secrets.token_urlsafe(32)
    code = mailer.new_code()
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    with write_tx() as c:
        insert(c, "email_challenges", dict(token_hash=hash_token(token), user_id=user_id,
            username=username, name=name, password_hash=password_hash, email=email,
            purpose=purpose, code_hash=hash_token(token + ":" + code), expires_at=expiry,
            created_at=utc_now(), language=language))
    try:
        mailer.send_code(email, code, purpose)
    except Exception:
        with write_tx() as c:
            c.execute("DELETE FROM email_challenges WHERE token_hash=?", (hash_token(token),))
        return jsonify(error="email_delivery_failed"), 503
    # Only revoke the old challenge after the replacement email was sent successfully.
    with write_tx() as c:
        if user_id:
            c.execute("DELETE FROM email_challenges WHERE user_id=? AND purpose=? AND token_hash<>?",
                      (user_id, purpose, hash_token(token)))
        if username:
            c.execute("DELETE FROM email_challenges WHERE username=? AND purpose=? AND token_hash<>?",
                      (username, purpose, hash_token(token)))
    return jsonify(verification_required=True, challenge=token, email_hint=email[0] + "***@" + email.rsplit("@", 1)[1])


def consume(token, code):
    db = get_db()
    row = db.execute("SELECT * FROM email_challenges WHERE token_hash=?", (hash_token(token),)).fetchone()
    if row is None:
        return None, "invalid_code"
    if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        with write_tx() as c:
            c.execute("DELETE FROM email_challenges WHERE id=?", (row["id"],))
        return None, "code_expired"
    if row["attempts"] >= 5:
        return None, "code_expired"  # keep the binding login marker until it actually expires
    if not hmac.compare_digest(row["code_hash"], hash_token(token + ":" + code)):
        with write_tx() as c:
            c.execute("UPDATE email_challenges SET attempts=attempts+1 WHERE id=?", (row["id"],))
        return None, "invalid_code"
    # Caller atomically consumes this row in its own write transaction.
    return row, None
