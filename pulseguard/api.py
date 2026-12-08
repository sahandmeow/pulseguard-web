"""Browser JSON API (cookie session). Every state change is CSRF-checked in create_app."""
from __future__ import annotations

import csv
import io
import json
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta

from flask import Blueprint, Response, abort, g, jsonify, request, session, current_app
from werkzeug.security import check_password_hash, generate_password_hash

from . import config, health, mailer, email_auth
from .db import get_db, insert, make_friend_code, utc_now, write_tx, today_utc
from .security import (
    admin_required, audit, client_ip, current_user, hash_token, json_body, login_required, new_token, num,
    password_problem, rate_limit, reset_limit, start_session, text, too_many,
)

bp = Blueprint("api", __name__, url_prefix="/api")

LANGS, THEMES, SIZES = ("nl", "en"), ("system", "light", "dark"), ("normal", "large", "xlarge")


def public_user(row) -> dict:
    return {
        "id": row["id"], "name": row["name"], "username": row["username"], "admin": bool(row["is_admin"]),
        "language": row["language"], "theme": row["theme"], "text_size": row["text_size"],
        "must_change_password": bool(row["must_change_password"]), "consent": bool(row["consent_at"]),
        "demo": bool(row["is_demo"]), "leaderboard_name": row["leaderboard_name"], "email": row["email"], "email_verified": bool(row["email_verified_at"]),
    }


@bp.errorhandler(400)
def bad_request(error):
    return jsonify(error=getattr(error, "description", "bad_request") or "bad_request"), 400


# ---------- auth ----------

@bp.post("/signup")
def signup():
    payload = json_body({"name", "username", "password", "consent", "language", "email"})
    if not rate_limit(f"signup:ip:{client_ip()}", 5, 3600):
        return too_many()
    name = text(payload.get("name"), 80, "name", required=True)
    username = text(payload.get("username"), 40, "username", required=True).lower()
    if len(username) < 3 or not all(c.isalnum() or c in "._-" for c in username):
        abort(400, "invalid_username")
    password = str(payload.get("password") or "")
    problem = password_problem(password, username)
    if problem:
        abort(400, problem)
    if payload.get("consent") is not True:
        abort(400, "consent_required")
    email = email_value(payload.get("email"))
    language = payload.get("language") if payload.get("language") in LANGS else "nl"
    if not rate_limit(f"signup:mail:{hash_token(email)}", 4, 3600):
        return too_many()
    connection = get_db()
    existing_email = connection.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone()
    if existing_email:
        if mailer.configured(connection):
            try:
                mailer.send_notice(email, "PulseGuard signup attempt",
                    "Someone tried to register with this email address. If that was not you, no action is needed.")
            except Exception:
                current_app.logger.exception("Signup notice delivery failed")
        return jsonify(verification_required=True, challenge=secrets.token_urlsafe(32),
                       email_hint=email[0] + "***@" + email.rsplit("@", 1)[1])
    return email_auth.create("signup", email, username=username, name=name,
                             password_hash=generate_password_hash(password), language=language)


@bp.post("/password/forgot")
def forgot_password():
    payload = json_body({"email"})
    email = email_value(payload.get("email"))
    if not rate_limit(f"reset:ip:{client_ip()}", 5, 3600):
        return too_many()
    if not rate_limit(f"reset:mail:{hash_token(email)}", 3, 3600):
        return jsonify(ok=True)
    row = get_db().execute(
        "SELECT id FROM users WHERE email=? AND email_verified_at IS NOT NULL AND is_demo=0",
        (email,)).fetchone()
    if row and mailer.configured():
        response = email_auth.create("reset", email, user_id=row["id"])
        if not isinstance(response, tuple):
            return jsonify(ok=True, challenge=response.get_json().get("challenge"))
    return jsonify(ok=True, challenge=secrets.token_urlsafe(32))


@bp.post("/password/reset")
def reset_password():
    payload = json_body({"challenge", "code", "password"})
    if not rate_limit(f"reset:verify:{client_ip()}", 20, 3600):
        return too_many()
    token = str(payload.get("challenge") or "")[:128]
    code = str(payload.get("code") or "")
    if not re.fullmatch(r"[0-9]{6}", code):
        return jsonify(error="invalid_code"), 400
    challenge, error = email_auth.consume(token, code)
    if error or challenge["purpose"] != "reset":
        return jsonify(error=error or "invalid_code"), 400
    connection = get_db()
    user = connection.execute("SELECT * FROM users WHERE id=?", (challenge["user_id"],)).fetchone()
    if not user or user["is_demo"]:
        return jsonify(error="account_gone"), 410
    password = str(payload.get("password") or "")
    problem = password_problem(password, user["username"])
    if problem:
        abort(400, problem)
    with write_tx() as c:
        if not c.execute("DELETE FROM email_challenges WHERE id=? AND attempts<5",
                         (challenge["id"],)).rowcount:
            return jsonify(error="invalid_code"), 400
        c.execute("UPDATE users SET password_hash=?,session_version=session_version+1,must_change_password=0 WHERE id=?",
                  (generate_password_hash(password), user["id"]))
        audit("password.reset", user["id"], user["id"], connection=c)
    try:
        mailer.send_notice(user["email"], "PulseGuard password changed",
                           "Your PulseGuard password was changed. If this wasn't you, contact the administrator.")
    except Exception:
        current_app.logger.exception("Password reset confirmation email failed")
    return jsonify(ok=True)



@bp.post("/login")
def login():
    payload = json_body({"username", "password"})
    username = str(payload.get("username") or "").strip().lower()[:40]
    password = str(payload.get("password") or "")[: config.PASSWORD_MAX]
    if not rate_limit(f"login:ip:{client_ip()}", 30, 900) or not rate_limit(f"login:acct:{username}", 6, 900):
        return too_many()
    connection = get_db()
    row = connection.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    # Always run one hash check so unknown usernames take the same time.
    ok = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password) and row is not None
    if not ok:
        with write_tx():
            audit("login.failed", row["id"] if row else None, None, {"username_known": row is not None})
        return jsonify(error="invalid_credentials"), 401
    # An outstanding challenge is binding: repeating the password cannot bypass email.
    pending = connection.execute(
        "SELECT expires_at FROM email_challenges WHERE user_id=? AND purpose='login' ORDER BY id DESC LIMIT 1",
        (row["id"],)).fetchone()
    pending_active = bool(pending and datetime.fromisoformat(pending["expires_at"]) > datetime.now().astimezone())
    if pending_active:
        session.clear()
        if not mailer.configured(connection):
            return jsonify(error="mail_not_configured"), 503
        return email_auth.create("login", row["email"], user_id=row["id"])
    if row["email_verified_at"] and row["email"] and mailer.configured(connection) and secrets.randbelow(5) == 0:
        session.clear()
        return email_auth.create("login", row["email"], user_id=row["id"])
    with write_tx():
        if password == config.LEGACY_DEFAULT_ADMIN_PASSWORD:
            connection.execute("UPDATE users SET must_change_password=1 WHERE id=?", (row["id"],))
        connection.execute("UPDATE users SET last_login_at=? WHERE id=?", (utc_now(), row["id"]))
        audit("login.ok", row["id"], row["id"])
    start_session(connection.execute("SELECT * FROM users WHERE id=?", (row["id"],)).fetchone())
    reset_limit(f"login:acct:{username}")
    return jsonify(ok=True)


DUMMY_HASH = generate_password_hash("timing-equaliser-not-a-real-password")


def email_value(value):
    email = str(value or "").strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        abort(400, "invalid_email")
    return email


@bp.post("/email/verify")
def verify_email():
    payload = json_body({"challenge", "code"})
    token = str(payload.get("challenge") or "")[:128]
    code = str(payload.get("code") or "")
    if not rate_limit(f"verify:{client_ip()}", 20, 900):
        return too_many()
    if not re.fullmatch(r"[0-9]{6}", code):
        return jsonify(error="invalid_code"), 400
    challenge, error = email_auth.consume(token, code)
    if error:
        return jsonify(error=error), 400
    if challenge["purpose"] == "email_change":
        user = current_user()
        if not user or user["id"] != challenge["user_id"]:
            return jsonify(error="auth_required"), 401
    try:
        with write_tx() as connection:
            deleted = connection.execute("DELETE FROM email_challenges WHERE id=? AND attempts<5",
                                         (challenge["id"],)).rowcount
            if not deleted:
                abort(400, "invalid_code")
            purpose = challenge["purpose"]
            if purpose == "signup":
                uid = insert(connection, "users", {
                    "name": challenge["name"], "username": challenge["username"],
                    "password_hash": challenge["password_hash"], "created_at": utc_now(),
                    "friend_code": make_friend_code(connection), "language": challenge["language"],
                    "email": challenge["email"], "email_verified_at": utc_now(),
                    "consent_at": utc_now(), "consent_version": config.CONSENT_VERSION,
                    "last_login_at": utc_now(),
                })
                audit("account.created", uid, uid, {"consent_version": config.CONSENT_VERSION})
            elif purpose == "login":
                uid = challenge["user_id"]
                if not connection.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone():
                    return jsonify(error="account_gone"), 410
                connection.execute("UPDATE users SET last_login_at=? WHERE id=?", (utc_now(), uid))
                audit("login.ok", uid, uid)
            elif purpose == "reset":
                return jsonify(error="invalid_code"), 400  # reset is consumed by /password/reset only
            elif purpose == "email_change":
                uid = challenge["user_id"]
                connection.execute("UPDATE users SET email=?,email_verified_at=? WHERE id=?",
                                   (challenge["email"], utc_now(), uid))
                audit("email.changed", uid, uid)
            else:
                abort(400, "invalid_code")
            row = connection.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    except sqlite3.IntegrityError:
        return jsonify(error="username_or_email_taken"), 409
    if challenge["purpose"] != "email_change":
        start_session(row)
        if challenge["purpose"] == "login":
            reset_limit(f"login:acct:{row['username']}")
    return jsonify(ok=True)


@bp.post("/account/email")
@login_required
def change_email():
    payload = json_body({"email", "password"})
    if not check_password_hash(g.user["password_hash"], str(payload.get("password") or "")):
        return jsonify(error="wrong_current_password"), 400
    email = email_value(payload.get("email"))
    if get_db().execute("SELECT 1 FROM users WHERE email=? AND id<>?", (email, g.user["id"])).fetchone():
        return jsonify(error="username_or_email_taken"), 400
    if not rate_limit(f"emailchange:{g.user['id']}", 3, 3600):
        return too_many()
    return email_auth.create("email_change", email, user_id=g.user["id"])


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@bp.get("/me")
@login_required
def me():
    connection = get_db()
    unread = connection.execute("SELECT COUNT(*) c FROM notifications WHERE user_id=? AND read_at IS NULL",
                                (g.user["id"],)).fetchone()["c"]
    caring = connection.execute(
        "SELECT g.owner_id id, u.name FROM care_grants g JOIN users u ON u.id=g.owner_id "
        "WHERE g.caregiver_id=? AND g.revoked_at IS NULL ORDER BY u.name", (g.user["id"],)).fetchall()
    return jsonify(public_user(g.user) | {
        "unread": unread, "caring_for": [dict(r) for r in caring],
        "session": {"idle_minutes": config.SESSION_IDLE_MINUTES},
    })


@bp.post("/session/ping")
@login_required
def ping():
    return jsonify(ok=True)


# ---------- account ----------

@bp.post("/account/consent")
@login_required
def consent():
    payload = json_body({"accept"})
    if payload.get("accept") is not True:
        abort(400, "consent_required")
    with write_tx() as c:
        c.execute("UPDATE users SET consent_at=?,consent_version=? WHERE id=? AND consent_at IS NULL",
                  (utc_now(), config.CONSENT_VERSION, g.user["id"]))
        audit("consent.accepted", g.user["id"], g.user["id"],
              {"version": config.CONSENT_VERSION}, connection=c)
    return jsonify(ok=True)



@bp.post("/account/profile")
@login_required
def update_profile():
    payload = json_body({"name", "leaderboard_name", "language", "theme", "text_size"})
    updates = {}
    if "name" in payload:
        updates["name"] = text(payload["name"], 80, "name", required=True)
    if "leaderboard_name" in payload:
        updates["leaderboard_name"] = text(payload["leaderboard_name"], 40, "leaderboard_name") or None
    for field, allowed in (("language", LANGS), ("theme", THEMES), ("text_size", SIZES)):
        if field in payload:
            if payload[field] not in allowed:
                abort(400, f"invalid_{field}")
            updates[field] = payload[field]
    if updates:
        with write_tx() as connection:
            sets = ",".join(f"{k}=?" for k in updates)
            connection.execute(f"UPDATE users SET {sets} WHERE id=?", (*updates.values(), g.user["id"]))
    return jsonify(ok=True)


@bp.post("/account/password")
@login_required
def change_password():
    payload = json_body({"current", "new"})
    if g.user["is_demo"]:
        return jsonify(error="demo_password_admin_only"), 403
    if not rate_limit(f"pwchange:{g.user['id']}", 10, 3600):
        return too_many()
    if not check_password_hash(g.user["password_hash"], str(payload.get("current") or "")):
        return jsonify(error="wrong_current_password"), 400
    new = str(payload.get("new") or "")
    problem = password_problem(new, g.user["username"])
    if problem:
        abort(400, problem)
    if check_password_hash(g.user["password_hash"], new):
        abort(400, "password_unchanged")
    with write_tx() as connection:
        connection.execute(
            "UPDATE users SET password_hash=?, must_change_password=0, session_version=session_version+1 WHERE id=?",
            (generate_password_hash(new), g.user["id"]))
        audit("password.changed", g.user["id"], g.user["id"])
        user = connection.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
    start_session(user)  # this browser stays signed in; every other session ends
    return jsonify(ok=True)


@bp.post("/account/logout-everywhere")
@login_required
def logout_everywhere():
    with write_tx() as connection:
        connection.execute("UPDATE users SET session_version=session_version+1 WHERE id=?", (g.user["id"],))
        audit("sessions.revoked", g.user["id"], g.user["id"])
    session.clear()
    return jsonify(ok=True)


@bp.post("/account/delete")
@login_required
def delete_account():
    payload = json_body({"password"})
    if g.user["is_admin"]:
        abort(400, "admin_cannot_delete")
    if g.user["is_demo"]:
        return jsonify(error="demo_account_admin_only"), 403
    if not check_password_hash(g.user["password_hash"], str(payload.get("password") or "")):
        return jsonify(error="wrong_current_password"), 400
    uid = g.user["id"]
    with write_tx() as connection:
        for table in ("entries", "notifications", "achievements", "readings", "alerts", "symptom_logs", "mood_logs",
                      "medication_logs", "medications", "thresholds", "api_keys", "api_requests"):
            connection.execute(f"DELETE FROM {table} WHERE user_id=?", (uid,))
        connection.execute("DELETE FROM care_invites WHERE owner_id=?", (uid,))
        connection.execute("DELETE FROM care_grants WHERE owner_id=? OR caregiver_id=?", (uid, uid))
        connection.execute("DELETE FROM friend_links WHERE user_low=? OR user_high=?", (uid, uid))
        connection.execute("DELETE FROM email_challenges WHERE user_id=? OR username=?", (uid, g.user["username"]))
        connection.execute("DELETE FROM rate_limits WHERE key IN (?, ?, ?)",
                           (f"login:acct:{g.user['username']}", f"emailchange:{uid}", f"reset:mail:{hash_token(g.user['email'] or '')}"))
        connection.execute(
            "UPDATE audit_log SET user_id=CASE WHEN user_id=? THEN NULL ELSE user_id END,"
            " actor_id=CASE WHEN actor_id=? THEN NULL ELSE actor_id END, ip=NULL"
            " WHERE user_id=? OR actor_id=?", (uid, uid, uid, uid))
        connection.execute("DELETE FROM users WHERE id=?", (uid,))
        audit("account.deleted", None, None, connection=connection)
    session.clear()
    if g.user["email_verified_at"] and g.user["email"] and mailer.configured():
        try:
            mailer.send_notice(g.user["email"], "PulseGuard account deleted",
                               "Your PulseGuard account and its health data were deleted.")
        except Exception:
            current_app.logger.exception("Account deletion confirmation email failed")
    return jsonify(ok=True)


@bp.get("/account/audit")
@login_required
def my_audit():
    rows = get_db().execute(
        "SELECT a.action, a.created_at, a.ip, a.actor_id, u.name actor_name FROM audit_log a "
         "LEFT JOIN users u ON u.id=a.actor_id WHERE a.user_id=? AND a.created_at >= ? "
        "ORDER BY a.id DESC LIMIT 100", (g.user["id"], g.user["created_at"])).fetchall()
    return jsonify(events=[dict(r) for r in rows])


# ---------- API keys ----------

@bp.get("/keys")
@login_required
def list_keys():
    rows = get_db().execute(
        "SELECT id,name,prefix,created_at,last_used_at FROM api_keys WHERE user_id=? AND revoked_at IS NULL ORDER BY id",
        (g.user["id"],)).fetchall()
    return jsonify(keys=[dict(r) for r in rows])


@bp.post("/keys")
@login_required
def create_key():
    """One API key per account: making a new one revokes the old one(s). The key is shown once."""
    payload = json_body({"name"})
    name = text(payload.get("name") or "API", 40, "name")
    token = new_token("pg_")
    with write_tx() as connection:
        revoked = connection.execute("UPDATE api_keys SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                                     (utc_now(), g.user["id"])).rowcount
        insert(connection, "api_keys", {"user_id": g.user["id"], "name": name, "prefix": token[:7],
                                        "key_hash": hash_token(token), "created_at": utc_now()})
        audit("api_key.regenerated" if revoked else "api_key.created", g.user["id"], g.user["id"], {"revoked": revoked})
    return jsonify(key=token, prefix=token[:7])  # shown once


@bp.delete("/keys")
@login_required
def revoke_all_keys():
    with write_tx() as connection:
        revoked = connection.execute("UPDATE api_keys SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                                     (utc_now(), g.user["id"])).rowcount
        if revoked:
            audit("api_key.revoked", g.user["id"], g.user["id"], {"count": revoked})
    return jsonify(ok=True, revoked=revoked)


@bp.get("/developer")
@login_required
def developer():
    """The API page: the active key (never the key itself), what arrived, and the latest readings from the API."""
    from .watch import MAX_BATCH, PER_HOUR
    connection = get_db()
    uid = g.user["id"]
    key = connection.execute("SELECT id,prefix,created_at,last_used_at FROM api_keys WHERE user_id=? AND revoked_at IS NULL "
                             "ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
    requests_ = []
    for row in connection.execute("SELECT id,ts,method,path,status,accepted,duplicates,rejected,error,errors,fields,devices,"
                                  "first_ts,last_ts FROM api_requests WHERE user_id=? ORDER BY id DESC LIMIT 50", (uid,)):
        item = dict(row)
        item["errors"] = json.loads(item["errors"]) if item["errors"] else []
        requests_.append(item)
    readings = connection.execute("SELECT ts,device,bpm,spo2,temp_c,steps,activity,created_at FROM readings "
                                  "WHERE user_id=? AND source='api' ORDER BY created_at DESC, ts DESC LIMIT 25", (uid,)).fetchall()
    since = (datetime.fromisoformat(utc_now()) - timedelta(hours=24)).isoformat(timespec="seconds")
    day = connection.execute("SELECT COUNT(*) n, COALESCE(SUM(accepted),0) a FROM api_requests WHERE user_id=? AND ts>=?",
                             (uid, since)).fetchone()
    return jsonify(key=dict(key) if key else None, requests=requests_, readings=[dict(r) for r in readings],
                   last_24h={"requests": day["n"], "accepted": day["a"]},
                   limits={"max_batch": MAX_BATCH, "per_hour": PER_HOUR})


@bp.delete("/developer/requests")
@login_required
def clear_requests():
    with write_tx() as connection:
        connection.execute("DELETE FROM api_requests WHERE user_id=?", (g.user["id"],))
        audit("api_log.cleared", g.user["id"], g.user["id"], {})
    return jsonify(ok=True)


@bp.delete("/keys/<int:key_id>")
@login_required
def revoke_key(key_id):
    with write_tx() as connection:
        cursor = connection.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL",
                                    (utc_now(), key_id, g.user["id"]))
        if cursor.rowcount:
            audit("api_key.revoked", g.user["id"], g.user["id"], {"id": key_id})
    return jsonify(ok=True)


# ---------- thresholds and alerts ----------

@bp.get("/thresholds")
@login_required
def get_thresholds():
    return jsonify(health.get_thresholds(get_db(), g.user["id"]) | {"defaults": health.DEFAULT_THRESHOLDS,
                                                                   "limits": health.THRESHOLD_LIMITS})


@bp.put("/thresholds")
@login_required
def put_thresholds():
    payload = json_body(set(health.DEFAULT_THRESHOLDS))
    values = {}
    for field, (low, high) in health.THRESHOLD_LIMITS.items():
        values[field] = num(payload.get(field), low, high, field, required=True)
    if values["bpm_low"] >= values["bpm_high"]:
        abort(400, "bpm_low_above_high")
    with write_tx() as connection:
        connection.execute(
            "INSERT INTO thresholds(user_id,bpm_low,bpm_high,spo2_low,temp_high,updated_at) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(user_id) DO UPDATE SET bpm_low=excluded.bpm_low,bpm_high=excluded.bpm_high,"
            "spo2_low=excluded.spo2_low,temp_high=excluded.temp_high,updated_at=excluded.updated_at",
            (g.user["id"], values["bpm_low"], values["bpm_high"], values["spo2_low"], values["temp_high"], utc_now()))
        audit("thresholds.changed", g.user["id"], g.user["id"], values)
    return jsonify(ok=True)


@bp.post("/alerts/<int:alert_id>/ack")
@login_required
def ack_alert(alert_id):
    with write_tx() as connection:
        connection.execute("UPDATE alerts SET acknowledged_at=? WHERE id=? AND user_id=? AND acknowledged_at IS NULL",
                           (utc_now(), alert_id, g.user["id"]))
    return jsonify(ok=True)


# ---------- read models ----------

@bp.get("/dashboard")
@login_required
def dashboard():
    connection = get_db()
    # Read first: only take SQLite's single-writer lock when an award is actually due.
    due = health.awards_due(connection, g.user["id"])
    if due:
        with write_tx() as connection:
            data = health.dashboard(connection, g.user["id"], award=True)
            health.milestones(connection, g.user["id"], award=True)
    else:
        data = health.dashboard(connection, g.user["id"], award=False)
    return jsonify(data)


@bp.get("/trends")
@login_required
def trends():
    return jsonify(health.trends(get_db(), g.user["id"], request.args.get("range", "7d")))


def _history_args():
    kind = request.args.get("type", "all")
    if kind not in ("all", "checkins", "symptoms", "mood", "medication", "alerts"):
        abort(400, "invalid_type")
    try:
        offset = max(0, min(int(request.args.get("offset", 0)), 500))
    except ValueError:
        abort(400, "invalid_offset")
    return kind, offset


@bp.get("/history")
@login_required
def history():
    kind, offset = _history_args()
    return jsonify(health.history_page(get_db(), g.user["id"], kind, offset))


@bp.get("/pulse")
@login_required
def pulse():
    try:
        days = int(request.args.get("days", 7))
    except ValueError:
        abort(400, "invalid_days")
    return jsonify(health.pulse(get_db(), g.user["id"], days))


@bp.get("/goals")
@login_required
def goals():
    connection = get_db()
    xp = connection.execute("SELECT COALESCE(SUM(xp),0) x FROM achievements WHERE user_id=?", (g.user["id"],)).fetchone()["x"]
    daily = health.goal_progress(connection, g.user["id"], award=False)
    return jsonify(daily=daily, overview=health.goals_overview(connection, g.user["id"], daily),
                   milestones=health.milestones(connection, g.user["id"], award=False),
                   streak=health.streak(connection, g.user["id"]), level=health.level_info(xp))


# ---------- manual logging ----------

@bp.post("/entries")
@login_required
def add_entry():
    payload = json_body({"date", "time", "steps", "sleep", "water", "weight", "bpm", "spo2", "notes"})
    if not rate_limit(f"entry:{g.user['id']}", 60, 3600):
        return too_many()
    try:
        with write_tx() as connection:
            result = health.store_entry(connection, g.user["id"], payload, "human")
    except ValueError as error:
        abort(400, str(error))
    return jsonify(ok=True, **result)


def _log_ts(payload) -> str:
    raw = payload.get("ts")
    if not raw:
        return health.iso(health.now_utc())
    try:
        ts = health.parse_ts(raw)
    except ValueError:
        abort(400, "invalid_ts")
    if ts > health.now_utc() + timedelta(minutes=5) or ts < health.now_utc() - timedelta(days=60):
        abort(400, "invalid_ts")
    return health.iso(ts)


@bp.post("/symptoms")
@login_required
def add_symptoms():
    payload = json_body({"symptoms", "severity", "notes", "ts", "custom"})
    custom = text(payload.get("custom"), 80, "custom")       # an own symptom, typed by the user
    items = payload.get("symptoms") if payload.get("symptoms") is not None else []
    if not isinstance(items, list) or any(s not in health.SYMPTOMS for s in items):
        abort(400, "invalid_symptoms")
    if custom and "other" not in items:
        items = items + ["other"]      # keeps older views meaningful: an own symptom is "something else"
    if not items:
        abort(400, "invalid_symptoms")
    severity = int(num(payload.get("severity"), 1, 5, "severity", required=True))
    with write_tx() as connection:
        insert(connection, "symptom_logs", {"user_id": g.user["id"], "ts": _log_ts(payload),
                                            "symptoms": json.dumps(sorted(set(items))), "severity": severity,
                                            "notes": text(payload.get("notes"), 1000, "notes"), "custom": custom or None,
                                            "created_at": utc_now()})
    urgent = "chest_pain" in items or "short_breath" in items or health.sounds_urgent(custom)
    # Free text can be serious too: the 112 advice also shows for an own symptom rated 5 ("heel erg").
    return jsonify(ok=True, show_emergency=(urgent and severity >= 3) or (bool(custom) and severity >= 5))


@bp.post("/mood")
@login_required
def add_mood():
    payload = json_body({"stress", "mood", "notes", "ts"})
    stress = num(payload.get("stress"), 1, 5, "stress")
    mood = num(payload.get("mood"), 1, 5, "mood")
    if stress is None and mood is None:
        abort(400, "missing_stress")
    with write_tx() as connection:
        insert(connection, "mood_logs", {"user_id": g.user["id"], "ts": _log_ts(payload),
                                         "stress": int(stress) if stress else None, "mood": int(mood) if mood else None,
                                         "notes": text(payload.get("notes"), 1000, "notes"), "created_at": utc_now()})
    return jsonify(ok=True)


@bp.get("/medications")
@login_required
def list_medications():
    rows = get_db().execute("SELECT id,name,dose,times_per_day,times,active FROM medications WHERE user_id=? ORDER BY active DESC,name",
                            (g.user["id"],)).fetchall()
    meds = [dict(r) | {"times": health.parse_times(r["times"])} for r in rows]
    return jsonify(medications=meds, today=health.medication_today(get_db(), g.user["id"]))


def _dose_times(value, count):
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > 6:
        abort(400, "invalid_times")
    cleaned = []
    for item in value:
        text_value = str(item or "").strip()
        if len(text_value) != 5 or text_value[2] != ":" or not text_value.replace(":", "").isdigit():
            abort(400, "invalid_times")
        hours, minutes = int(text_value[:2]), int(text_value[3:])
        if hours > 23 or minutes > 59:
            abort(400, "invalid_times")
        cleaned.append(text_value)
    return json.dumps(sorted(set(cleaned)))


@bp.post("/medications")
@login_required
def add_medication():
    payload = json_body({"name", "dose", "times_per_day", "times"})
    with write_tx() as connection:
        count = connection.execute("SELECT COUNT(*) c FROM medications WHERE user_id=? AND active=1", (g.user["id"],)).fetchone()["c"]
        if count >= 30:
            abort(400, "too_many_medications")
        insert(connection, "medications", {"user_id": g.user["id"], "name": text(payload.get("name"), 80, "name", required=True),
                                           "dose": text(payload.get("dose"), 60, "dose"),
                                           "times_per_day": int(num(payload.get("times_per_day") or len(payload.get("times") or []) or 1, 1, 6, "times_per_day")),
                                           "times": _dose_times(payload.get("times"), None),
                                           "created_at": utc_now()})
    return jsonify(ok=True)


@bp.put("/medications/<int:med_id>/times")
@login_required
def set_medication_times(med_id):
    payload = json_body({"times"})
    times = _dose_times(payload.get("times") or [], None)
    count = max(1, len(json.loads(times)))
    with write_tx() as connection:
        cursor = connection.execute("UPDATE medications SET times=?, times_per_day=? WHERE id=? AND user_id=? AND active=1",
                                    (times, count, med_id, g.user["id"]))
        if not cursor.rowcount:
            abort(404)
    return jsonify(ok=True)


@bp.delete("/medications/<int:med_id>")
@login_required
def archive_medication(med_id):
    with write_tx() as connection:
        connection.execute("UPDATE medications SET active=0 WHERE id=? AND user_id=?", (med_id, g.user["id"]))
    return jsonify(ok=True)


@bp.post("/medications/<int:med_id>/log")
@login_required
def log_medication(med_id):
    payload = json_body({"status", "ts"})
    if payload.get("status") not in ("taken", "skipped"):
        abort(400, "invalid_status")
    with write_tx() as connection:
        if not connection.execute("SELECT 1 FROM medications WHERE id=? AND user_id=? AND active=1", (med_id, g.user["id"])).fetchone():
            abort(404)
        insert(connection, "medication_logs", {"user_id": g.user["id"], "medication_id": med_id, "ts": _log_ts(payload),
                                               "status": payload["status"], "created_at": utc_now()})
    return jsonify(ok=True)


# ---------- notifications ----------

@bp.get("/notifications")
@login_required
def notifications():
    rows = get_db().execute("SELECT id,kind,reference,message,created_at,read_at FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 200",
                            (g.user["id"],)).fetchall()
    return jsonify(notifications=[dict(r) for r in rows])


@bp.post("/notifications/read")
@login_required
def read_notifications():
    with write_tx() as connection:
        connection.execute("UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL", (utc_now(), g.user["id"]))
    return jsonify(ok=True)


# ---------- exports ----------

def _period():
    try:
        end = date.fromisoformat(request.args.get("end") or today_utc().isoformat())
        start = date.fromisoformat(request.args.get("start") or (end - timedelta(days=29)).isoformat())
    except ValueError:
        abort(400, "invalid_period")
    if start > end or (end - start).days > 366:
        abort(400, "invalid_period")
    return start.isoformat(), end.isoformat()


def _export_allowed(user_id):
    return rate_limit(f"export:{user_id}", 30, 3600)


@bp.get("/export.csv")
@login_required
def export_csv():
    if not _export_allowed(g.user["id"]):
        return too_many()
    start, end = _period()
    end_next = (date.fromisoformat(end) + timedelta(days=1)).isoformat()
    connection = get_db()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "timestamp", "bpm", "spo2", "temp_c", "steps", "sleep_h", "water_l", "weight_kg",
                     "stress", "mood", "symptoms", "severity", "medication", "status", "notes"])
    for r in connection.execute("SELECT ts,bpm,spo2,temp_c,steps FROM readings WHERE user_id=? AND ts>=? AND ts<? ORDER BY ts",
                                (g.user["id"], start, end_next)):
        writer.writerow(["reading", r["ts"], r["bpm"], r["spo2"], r["temp_c"], r["steps"], "", "", "", "", "", "", "", "", "", ""])
    for r in connection.execute("SELECT * FROM entries WHERE user_id=? AND entry_date>=? AND entry_date<=? ORDER BY entry_date",
                                (g.user["id"], start, end)):
        writer.writerow(["checkin", f"{r['entry_date']}T{r['entry_time'] or '00:00'}", r["bpm"], r["spo2"], "", r["steps"], r["sleep"],
                         r["water"], r["weight"], "", "", "", "", "", "", _csv_safe(r["notes"])])
    for r in connection.execute("SELECT * FROM mood_logs WHERE user_id=? AND ts>=? AND ts<? ORDER BY ts", (g.user["id"], start, end_next)):
        writer.writerow(["mood", r["ts"], "", "", "", "", "", "", "", r["stress"], r["mood"], "", "", "", "", _csv_safe(r["notes"])])
    for r in connection.execute("SELECT * FROM symptom_logs WHERE user_id=? AND ts>=? AND ts<? ORDER BY ts", (g.user["id"], start, end_next)):
        listed = " ".join(json.loads(r["symptoms"])) + (f" ({r['custom']})" if r["custom"] else "")
        writer.writerow(["symptom", r["ts"], "", "", "", "", "", "", "", "", "", _csv_safe(listed), r["severity"],
                         "", "", _csv_safe(r["notes"])])
    for r in connection.execute("SELECT l.ts,l.status,m.name FROM medication_logs l JOIN medications m ON m.id=l.medication_id "
                                "WHERE l.user_id=? AND l.ts>=? AND l.ts<? ORDER BY l.ts", (g.user["id"], start, end_next)):
        writer.writerow(["medication", r["ts"], "", "", "", "", "", "", "", "", "", "", "", _csv_safe(r["name"]), r["status"], ""])
    with write_tx():
        audit("export.csv", g.user["id"], g.user["id"], {"start": start, "end": end})
    return Response("﻿" + buffer.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="pulseguard-{start}-{end}.csv"'})


def _csv_safe(value):
    """Neutralise spreadsheet formula injection (=, +, -, @ at the start of a cell)."""
    value = str(value or "")
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


@bp.get("/export.json")
@login_required
def export_json():
    if not _export_allowed(g.user["id"]):
        return too_many()
    uid = g.user["id"]
    connection = get_db()

    def rows(sql):
        return [dict(r) for r in connection.execute(sql, (uid,))]

    data = {
        "format": "pulseguard-export/1", "exported_at": utc_now(),
        "account": {k: g.user[k] for k in ("name", "username", "created_at", "language", "consent_at", "consent_version")},
        "thresholds": health.get_thresholds(connection, uid),
        "readings": rows("SELECT ts,device,bpm,spo2,temp_c,steps,activity,source FROM readings WHERE user_id=? ORDER BY ts"),
        "checkins": rows("SELECT entry_date,entry_time,steps,sleep,water,weight,bpm,spo2,notes,source FROM entries WHERE user_id=? ORDER BY entry_date"),
        "symptoms": rows("SELECT ts,symptoms,custom,severity,notes FROM symptom_logs WHERE user_id=? ORDER BY ts"),
        "mood": rows("SELECT ts,stress,mood,notes FROM mood_logs WHERE user_id=? ORDER BY ts"),
        "medications": rows("SELECT id,name,dose,times_per_day,times,active,created_at FROM medications WHERE user_id=?"),
        "medication_logs": rows("SELECT medication_id,ts,status FROM medication_logs WHERE user_id=? ORDER BY ts"),
        "alerts": rows("SELECT kind,severity,value,threshold,reading_ts,created_at,acknowledged_at FROM alerts WHERE user_id=? ORDER BY id"),
        "care_grants": rows("SELECT label,created_at,revoked_at FROM care_grants WHERE owner_id=?"),
        "audit_log": rows("SELECT action,created_at,ip FROM audit_log WHERE user_id=? ORDER BY id"),
    }
    for item in data["symptoms"]:
        item["symptoms"] = json.loads(item["symptoms"])
    with write_tx():
        audit("export.json", uid, uid)
    return Response(json.dumps(data, ensure_ascii=False, indent=1), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="pulseguard-export-{today_utc().isoformat()}.json"'})


@bp.get("/report")
@login_required
def report():
    start, end = _period()
    with write_tx() as connection:
        audit("report.viewed", g.user["id"], g.user["id"], {"start": start, "end": end})
    return jsonify(health.report(get_db(), g.user["id"], start, end) | {"patient": {"name": g.user["name"]}})


# ---------- caregiver access ----------

@bp.get("/care")
@login_required
def care_overview():
    connection = get_db()
    uid = g.user["id"]
    grants = connection.execute(
        "SELECT g.id, g.label, g.created_at, u.name caregiver_name, u.username caregiver_username, "
        "(SELECT MAX(created_at) FROM audit_log a WHERE a.user_id=g.owner_id AND a.actor_id=g.caregiver_id AND a.action='care.viewed') last_viewed "
        "FROM care_grants g JOIN users u ON u.id=g.caregiver_id WHERE g.owner_id=? AND g.revoked_at IS NULL ORDER BY g.id", (uid,)).fetchall()
    invites = connection.execute(
        "SELECT id,label,created_at,expires_at FROM care_invites WHERE owner_id=? AND used_at IS NULL AND expires_at>? ORDER BY id",
        (uid, utc_now())).fetchall()
    patients = connection.execute(
        "SELECT g.owner_id id, u.name, g.created_at FROM care_grants g JOIN users u ON u.id=g.owner_id "
        "WHERE g.caregiver_id=? AND g.revoked_at IS NULL ORDER BY u.name", (uid,)).fetchall()
    return jsonify(grants=[dict(r) for r in grants], invites=[dict(r) for r in invites], patients=[dict(r) for r in patients])


@bp.post("/care/invites")
@login_required
def create_invite():
    payload = json_body({"label"})
    label = text(payload.get("label"), 60, "label", required=True)
    if not rate_limit(f"invite:{g.user['id']}", 10, 86400):
        return too_many()
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    import secrets
    code = "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3))
    expires = health.iso(health.now_utc() + timedelta(days=7))
    with write_tx() as connection:
        insert(connection, "care_invites", {"owner_id": g.user["id"], "label": label, "code_hash": hash_token(code),
                                            "created_at": utc_now(), "expires_at": expires})
        audit("care.invite_created", g.user["id"], g.user["id"], {"label": label})
    return jsonify(code=code, expires_at=expires)


@bp.delete("/care/invites/<int:invite_id>")
@login_required
def delete_invite(invite_id):
    with write_tx() as connection:
        connection.execute("DELETE FROM care_invites WHERE id=? AND owner_id=? AND used_at IS NULL", (invite_id, g.user["id"]))
    return jsonify(ok=True)


@bp.post("/care/accept")
@login_required
def accept_invite():
    payload = json_body({"code"})
    if not rate_limit(f"care_accept:{g.user['id']}", 10, 3600):
        return too_many()
    code = str(payload.get("code") or "").strip().upper()
    with write_tx() as connection:
        invite = connection.execute("SELECT * FROM care_invites WHERE code_hash=? AND used_at IS NULL AND expires_at>?",
                                    (hash_token(code), utc_now())).fetchone()
        if not invite or invite["owner_id"] == g.user["id"]:
            return jsonify(error="invalid_code"), 400
        if not connection.execute("SELECT 1 FROM care_grants WHERE owner_id=? AND caregiver_id=? AND revoked_at IS NULL",
                                  (invite["owner_id"], g.user["id"])).fetchone():
            insert(connection, "care_grants", {"owner_id": invite["owner_id"], "caregiver_id": g.user["id"],
                                               "label": invite["label"], "created_at": utc_now()})
        connection.execute("UPDATE care_invites SET used_at=?, used_by=? WHERE id=?", (utc_now(), g.user["id"], invite["id"]))
        audit("care.granted", invite["owner_id"], g.user["id"], {"label": invite["label"]})
        insert(connection, "notifications", {"user_id": invite["owner_id"], "kind": "care_granted", "reference": str(g.user["id"]),
                                             "message": json.dumps({"name": g.user["name"]}), "created_at": utc_now()})
    return jsonify(ok=True, owner_id=invite["owner_id"])


@bp.delete("/care/grants/<int:grant_id>")
@login_required
def revoke_grant(grant_id):
    """Owner revokes a caregiver, or a caregiver stops viewing someone."""
    with write_tx() as connection:
        grant = connection.execute("SELECT * FROM care_grants WHERE id=? AND revoked_at IS NULL", (grant_id,)).fetchone()
        if not grant or g.user["id"] not in (grant["owner_id"], grant["caregiver_id"]):
            abort(404)
        connection.execute("UPDATE care_grants SET revoked_at=? WHERE id=?", (utc_now(), grant_id))
        audit("care.revoked", grant["owner_id"], g.user["id"], {"label": grant["label"]})
    return jsonify(ok=True)


@bp.delete("/care/patients/<int:owner_id>")
@login_required
def leave_patient(owner_id):
    with write_tx() as connection:
        grant = connection.execute("SELECT id,label FROM care_grants WHERE owner_id=? AND caregiver_id=? AND revoked_at IS NULL",
                                   (owner_id, g.user["id"])).fetchone()
        if grant:
            connection.execute("UPDATE care_grants SET revoked_at=? WHERE id=?", (utc_now(), grant["id"]))
            audit("care.revoked", owner_id, g.user["id"], {"label": grant["label"]})
    return jsonify(ok=True)


def _grant_or_404(owner_id: int):
    """Server-side enforcement: every caregiver read needs an active grant row."""
    connection = get_db()
    grant = connection.execute(
        "SELECT g.*, u.name owner_name FROM care_grants g JOIN users u ON u.id=g.owner_id "
        "WHERE g.owner_id=? AND g.caregiver_id=? AND g.revoked_at IS NULL", (owner_id, g.user["id"])).fetchone()
    if not grant:
        abort(404)
    return grant


def _care_view_audit(owner_id: int, what: str):
    with write_tx():
        last = get_db().execute(
            "SELECT created_at FROM audit_log WHERE user_id=? AND actor_id=? AND action='care.viewed' ORDER BY id DESC LIMIT 1",
            (owner_id, g.user["id"])).fetchone()
        # One record per 10 minutes per caregiver keeps the log useful, not noisy.
        if not last or last["created_at"] < health.iso(health.now_utc() - timedelta(minutes=10)):
            audit("care.viewed", owner_id, g.user["id"], {"what": what})


@bp.get("/care/<int:owner_id>/dashboard")
@login_required
def care_dashboard(owner_id):
    grant = _grant_or_404(owner_id)
    _care_view_audit(owner_id, "dashboard")
    data = health.dashboard(get_db(), owner_id, award=False)
    data.pop("level", None)
    return jsonify(data | {"patient": {"id": owner_id, "name": grant["owner_name"]}, "read_only": True})


@bp.get("/care/<int:owner_id>/trends")
@login_required
def care_trends(owner_id):
    _grant_or_404(owner_id)
    _care_view_audit(owner_id, "trends")
    return jsonify(health.trends(get_db(), owner_id, request.args.get("range", "7d")))


@bp.get("/care/<int:owner_id>/history")
@login_required
def care_history(owner_id):
    _grant_or_404(owner_id)
    _care_view_audit(owner_id, "history")
    kind, offset = _history_args()
    return jsonify(health.history_page(get_db(), owner_id, kind, offset))


@bp.get("/care/<int:owner_id>/pulse")
@login_required
def care_pulse(owner_id):
    _grant_or_404(owner_id)
    _care_view_audit(owner_id, "pulse")
    try:
        days = int(request.args.get("days", 7))
    except ValueError:
        abort(400, "invalid_days")
    return jsonify(health.pulse(get_db(), owner_id, days))


@bp.get("/care/<int:owner_id>/report")
@login_required
def care_report(owner_id):
    grant = _grant_or_404(owner_id)
    start, end = _period()
    _care_view_audit(owner_id, "report")
    return jsonify(health.report(get_db(), owner_id, start, end) | {"patient": {"name": grant["owner_name"]}})


# ---------- admin ----------

@bp.get("/admin/config")
@admin_required
def admin_config():
    connection = get_db()
    selected = [r["quest_key"] for r in connection.execute("SELECT quest_key FROM daily_quest_choices ORDER BY id")]
    ltq = [dict(r) for r in connection.execute("SELECT * FROM long_term_quests ORDER BY category,target,id")]
    users = [dict(r) for r in connection.execute(
        "SELECT id,name,username,created_at,last_login_at,is_admin,is_demo,must_change_password FROM users ORDER BY id")]
    settings = mailer.settings(connection)
    return jsonify(mail={"host": settings["host"], "port": settings["port"],
                         "configured": bool(settings["password_ciphertext"])} if settings else
                   {"host": "mail.pulseguard-technologies.nl", "port": 465, "configured": False},
                   pool=[{"key": q["key"], "xp": q["xp"], "needs": q["needs"]} for q in health.DAILY_POOL],
                   selected=selected, ltq=ltq, users=users)


@bp.post("/admin/mail")
@admin_required
def save_mail():
    payload = json_body({"host", "port", "password"})
    host = text(payload.get("host"), 253, "host", required=True).lower()
    if host not in mailer.ALLOWED_SMTP_HOSTS:
        abort(400, "invalid_host")
    port = payload.get("port")
    if port not in (465, 587):
        abort(400, "invalid_port")
    password = str(payload.get("password") or "")
    current = mailer.settings()
    if not password and not (current and current["password_ciphertext"]):
        abort(400, "missing_password")
    if len(password) > 256:
        abort(400, "invalid_password")
    encrypted = mailer.cipher().encrypt(password.encode()).decode() if password else current["password_ciphertext"]
    with write_tx() as c:
        c.execute("""INSERT INTO mail_settings(id,host,port,password_ciphertext) VALUES(1,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET host=excluded.host,port=excluded.port,
                  password_ciphertext=excluded.password_ciphertext""", (host, port, encrypted))
        audit("admin.mail_updated", None, g.user["id"])
    return jsonify(ok=True)


@bp.post("/admin/mail/test")
@admin_required
def test_mail():
    email = email_value(json_body({"email"}).get("email"))
    if not rate_limit(f"mailtest:{g.user['id']}", 5, 3600):
        return too_many()
    try:
        mailer.send_code(email, mailer.new_code(), "SMTP test")
    except Exception:
        return jsonify(error="email_delivery_failed"), 503
    return jsonify(ok=True)


@bp.post("/admin/daily-goals")
@admin_required
def save_daily_goals():
    payload = json_body({"keys"})
    keys = payload.get("keys")
    if not isinstance(keys, list):
        abort(400, "invalid_keys")
    cleaned = list(dict.fromkeys(k for k in keys if k in health.POOL_BY_KEY))[:3]
    with write_tx() as connection:
        connection.execute("DELETE FROM daily_quest_choices")
        connection.executemany("INSERT INTO daily_quest_choices(quest_key) VALUES(?)", [(k,) for k in cleaned])
        audit("admin.daily_goals", None, g.user["id"], {"keys": cleaned})
    return jsonify(ok=True, selected=cleaned)


@bp.post("/admin/milestones")
@admin_required
def create_milestone():
    payload = json_body({"title", "metric", "target", "reward", "category"})
    title = text(payload.get("title"), 100, "title", required=True)
    metric = payload.get("metric")
    if metric not in ("steps", "sleep", "water", "checkins"):
        abort(400, "invalid_metric")
    target = num(payload.get("target"), 0.1, 1e9, "target", required=True)
    reward = int(num(payload.get("reward") or 0, 0, 100000, "reward"))
    with write_tx() as connection:
        insert(connection, "long_term_quests", {"title": title, "metric": metric, "target": target, "reward": reward,
                                                "category": text(payload.get("category") or "Custom", 60, "category"), "active": 1})
        audit("admin.milestone_created", None, g.user["id"], {"title": title})
    return jsonify(ok=True)


@bp.post("/admin/users/<int:user_id>/reset-password")
@admin_required
def admin_reset_password(user_id):
    import secrets
    temporary = secrets.token_urlsafe(12)
    with write_tx() as connection:
        target = connection.execute("SELECT is_demo FROM users WHERE id=? AND id<>?",
                                    (user_id, g.user["id"])).fetchone()
        if not target or not target["is_demo"]:
            return jsonify(error="demo_only"), 403
        connection.execute(
            "UPDATE users SET password_hash=?, must_change_password=0, session_version=session_version+1 WHERE id=?",
            (generate_password_hash(temporary), user_id))
        audit("admin.password_reset", user_id, g.user["id"])
    return jsonify(temporary_password=temporary)

# ---------- friends: XP visibility only; never expose health data here ----------

def _xp(connection, user_id):
    return int(connection.execute(
        "SELECT COALESCE(SUM(xp),0) FROM achievements WHERE user_id=?", (user_id,)
    ).fetchone()[0])


@bp.get("/friends")
@login_required
def friends():
    c = get_db()
    uid = g.user["id"]
    links = c.execute(
        """SELECT f.user_low, f.user_high, f.requested_by, f.status,
                  u.id, u.name, u.username, u.friend_code
           FROM friend_links f JOIN users u
             ON u.id=CASE WHEN f.user_low=? THEN f.user_high ELSE f.user_low END
           WHERE f.user_low=? OR f.user_high=? ORDER BY f.created_at DESC""",
        (uid, uid, uid)).fetchall()
    return jsonify(code=g.user["friend_code"], friends=[
        {"id": r["id"], "name": r["name"], "username": r["username"],
         "friend_code": r["friend_code"] if r["status"] == "accepted" else None,
         "xp": _xp(c, r["id"]) if r["status"] == "accepted" else None,
         "status": r["status"], "incoming": r["status"] == "pending" and r["requested_by"] != uid}
        for r in links])


@bp.post("/friends")
@login_required
def request_friend():
    code = text(json_body({"code"}).get("code"), 20, "code", required=True).upper()
    if not rate_limit(f"friendreq:{g.user['id']}", 20, 3600):
        return too_many()
    with write_tx() as c:
        other = c.execute("SELECT id,name FROM users WHERE friend_code=?", (code,)).fetchone()
        if not other:
            return jsonify(error="unknown_friend_code"), 404
        uid, oid = g.user["id"], other["id"]
        if uid == oid:
            return jsonify(error="cannot_add_self"), 400
        low, high = sorted((uid, oid))
        old = c.execute("SELECT status FROM friend_links WHERE user_low=? AND user_high=?", (low,high)).fetchone()
        if old:
            return jsonify(error="friend_request_exists"), 409
        c.execute("INSERT INTO friend_links(user_low,user_high,requested_by,status,created_at) VALUES(?,?,?,'pending',?)",
                  (low, high, uid, utc_now()))
        insert(c, "notifications", dict(user_id=oid, kind="friend_request",
                  message=json.dumps({"name": g.user["name"]}), created_at=utc_now()))
        audit("friend.request", oid, uid, connection=c)
    return jsonify(ok=True)


@bp.post("/friends/<int:user_id>/respond")
@login_required
def respond_friend(user_id):
    decision = json_body({"accept"}).get("accept")
    if not isinstance(decision, bool):
        abort(400, "invalid_decision")
    uid = g.user["id"]
    low, high = sorted((uid, user_id))
    with write_tx() as c:
        row = c.execute("SELECT requested_by,status FROM friend_links WHERE user_low=? AND user_high=?",
                        (low,high)).fetchone()
        if not row or row["status"] != "pending" or row["requested_by"] == uid:
            return jsonify(error="request_not_found"), 404
        if decision:
            c.execute("UPDATE friend_links SET status='accepted',responded_at=? WHERE user_low=? AND user_high=?",
                      (utc_now(),low,high))
        else:
            c.execute("DELETE FROM friend_links WHERE user_low=? AND user_high=?", (low,high))
        insert(c,"notifications",dict(user_id=user_id,kind="friend_response",
                message=json.dumps({"name": g.user["name"], "accepted": decision}),
                created_at=utc_now()))
        audit("friend.respond", user_id, uid, {"accepted":decision}, connection=c)
    return jsonify(ok=True)


@bp.delete("/friends/<int:user_id>")
@login_required
def remove_friend(user_id):
    uid = g.user["id"]
    low,high = sorted((uid,user_id))
    with write_tx() as c:
        link = c.execute("SELECT status FROM friend_links WHERE user_low=? AND user_high=?",(low,high)).fetchone()
        if not link:
            return jsonify(error="friend_not_found"),404
        other = c.execute("SELECT is_admin,is_demo FROM users WHERE id=?",(user_id,)).fetchone()
        if g.user["is_demo"] and other and other["is_admin"]:
            return jsonify(error="demo_admin_friendship"),403
        c.execute("DELETE FROM friend_links WHERE user_low=? AND user_high=?",(low,high))
        audit("friend.removed", user_id, uid, connection=c)
    return jsonify(ok=True)


@bp.get("/leaderboards")
@login_required
def leaderboards():
    c = get_db()
    uid = g.user["id"]
    people = c.execute(
        """SELECT u.id, u.name, u.username, COALESCE(SUM(a.xp),0) xp
           FROM users u LEFT JOIN achievements a ON a.user_id=u.id
           WHERE u.id=? OR EXISTS(
              SELECT 1 FROM friend_links f
              WHERE f.status='accepted'
                AND ((f.user_low=? AND f.user_high=u.id)
                  OR (f.user_high=? AND f.user_low=u.id)))
           GROUP BY u.id ORDER BY xp DESC, u.id LIMIT 1000""", (uid,uid,uid)).fetchall()
    global_people = c.execute(
        """SELECT u.id,COALESCE(NULLIF(u.leaderboard_name,''),u.username) name,COALESCE(SUM(a.xp),0) xp
           FROM users u LEFT JOIN achievements a ON a.user_id=u.id
           WHERE u.leaderboard_opt_in=1
           GROUP BY u.id ORDER BY xp DESC,u.id LIMIT 1000""").fetchall()
    return jsonify(friends=[dict(p) for p in people], global_board=[dict(p) for p in global_people],
                   opted_in=bool(g.user["leaderboard_opt_in"]))


@bp.post("/leaderboards/opt-in")
@login_required
def leaderboard_opt():
    value = json_body({"enabled"}).get("enabled")
    if not isinstance(value,bool):
        abort(400,"invalid_enabled")
    with write_tx() as c:
        c.execute("UPDATE users SET leaderboard_opt_in=? WHERE id=?", (int(value),g.user["id"]))
        audit("leaderboard.opt_in",g.user["id"],g.user["id"],{"enabled":value},connection=c)
    return jsonify(ok=True)


@bp.delete("/entries/<int:entry_id>")
@login_required
def remove_entry(entry_id):
    with write_tx() as c:
        row = c.execute("SELECT user_id FROM entries WHERE id=?",(entry_id,)).fetchone()
        if not row or row["user_id"] != g.user["id"]:
            return jsonify(error="entry_not_found"),404
        if g.user["is_demo"]:
            return jsonify(error="demo_entry_admin_only"),403
        c.execute("DELETE FROM entries WHERE id=?",(entry_id,))
        audit("entry.deleted",g.user["id"],g.user["id"],connection=c)
    return jsonify(ok=True)


@bp.get("/admin/demos")
@admin_required
def admin_demos():
    c = get_db()
    accounts = c.execute("SELECT id,name,username FROM users WHERE is_demo=1 ORDER BY username").fetchall()
    return jsonify(accounts=[{"id": u["id"], "name": u["name"], "username":u["username"],
           "entries":[dict(r) for r in c.execute(
                "SELECT id,entry_date,entry_time,source,steps,sleep,water,notes FROM entries WHERE user_id=? ORDER BY id DESC LIMIT 100",
                (u["id"],)).fetchall()]} for u in accounts])


@bp.post("/admin/demos/<int:user_id>/entries")
@admin_required
def admin_demo_entry(user_id):
    payload = json_body({"date","time","steps","sleep","water","weight","bpm","spo2","notes"})
    with write_tx() as c:
        u = c.execute("SELECT 1 FROM users WHERE id=? AND is_demo=1",(user_id,)).fetchone()
        if not u:
            return jsonify(error="demo_not_found"),404
        try:
            result=health.store_entry(c,user_id,payload,"human")
        except ValueError as error:
            abort(400,str(error))
        audit("admin.demo_entry",user_id,g.user["id"],connection=c)
    return jsonify(ok=True,**result)


@bp.delete("/admin/demos/<int:user_id>/entries/<int:entry_id>")
@admin_required
def admin_delete_demo_entry(user_id,entry_id):
    with write_tx() as c:
        u=c.execute("SELECT 1 FROM users WHERE id=? AND is_demo=1",(user_id,)).fetchone()
        if not u:
            return jsonify(error="demo_not_found"),404
        cursor=c.execute("DELETE FROM entries WHERE id=? AND user_id=?",(entry_id,user_id))
        if not cursor.rowcount:
            return jsonify(error="entry_not_found"),404
        audit("admin.demo_entry_deleted",user_id,g.user["id"],connection=c)
    return jsonify(ok=True)
