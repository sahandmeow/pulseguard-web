"""Offline regression checks using disposable legacy and fresh SQLite databases."""
import hashlib
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from werkzeug.security import generate_password_hash

os.environ.setdefault("INITIAL_ADMIN_PASSWORD", "test-admin-password-only-not-production-123")
os.environ.setdefault("SECRET_KEY", "test-secret-only-" + "x" * 48)
from pulseguard import create_app, api, mailer
from pulseguard.db import connect, today_utc


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = os.path.join(self.temp.name, "health.db")
        with sqlite3.connect(self.db) as c:
            c.executescript("""
                CREATE TABLE users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE,
                                   password_hash TEXT NOT NULL,created_at TEXT NOT NULL);
                CREATE TABLE entries(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,date TEXT NOT NULL,
                                     created TEXT NOT NULL);
                CREATE TABLE notifications(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,type TEXT NOT NULL,
                                           message TEXT NOT NULL,created_at TEXT NOT NULL);
                CREATE TABLE long_term_quests(id INTEGER PRIMARY KEY,name TEXT NOT NULL,xp INTEGER NOT NULL);
            """)
            c.execute("INSERT INTO users(name,username,password_hash,created_at) VALUES(?,?,?,?)",
                      ("Original admin", "admin", generate_password_hash("test-admin-password-only-not-production-123"),
                       "2025-11-01T00:00:00"))
        self.app = create_app(self.db)
        self.client = self.app.test_client()
        self.header = {"X-PulseGuard": "1"}
        with connect(self.db) as c:
            c.execute("""INSERT INTO users(name,username,password_hash,created_at,friend_code,
                          email,email_verified_at,consent_at) VALUES(?,?,?,?,?,?,?,?)""",
                      ("Original member", "member", generate_password_hash("Member-password-12345"),
                       "2025-11-01T00:00:00", "TESTCODE01", "member@example.test",
                       "2025-11-01T00:00:00", "2025-11-01T00:00:00"))

    def post(self, path, obj, client=None):
        return (client or self.client).post(path, json=obj, headers=self.header)

    def test_legacy_schema_and_consent(self):
        self.assertEqual(self.post("/api/login", {"username": "admin",
                         "password": "test-admin-password-only-not-production-123"}).status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 403)
        self.assertEqual(self.post("/api/account/consent", {"accept": True}).status_code, 200)
        self.assertEqual(self.post("/api/entries", {"date": today_utc().isoformat(),
                          "steps": 500, "sleep": 1.5}).status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 200)
        with connect(self.db) as db:
            self.assertEqual(db.execute("SELECT created,date FROM entries ORDER BY id DESC LIMIT 1").fetchone()["date"],
                             today_utc().isoformat())
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users WHERE is_admin=1").fetchone()[0], 1)

    def test_login_challenge_is_binding_and_reset_revokes_sessions(self):
        sent = []
        with patch.object(mailer, "configured", return_value=True), \
             patch.object(mailer, "send_code", side_effect=lambda *args: sent.append(args)), \
             patch.object(mailer, "send_notice"), patch.object(api.secrets, "randbelow", return_value=0):
            first = self.post("/api/login", {"username": "member", "password": "Member-password-12345"}).json
            self.assertTrue(first["verification_required"])
        with patch.object(mailer, "configured", return_value=True), \
             patch.object(mailer, "send_code", side_effect=lambda *args: sent.append(args)), \
             patch.object(api.secrets, "randbelow", return_value=4):
            retry = self.post("/api/login", {"username": "member", "password": "Member-password-12345"}).json
            self.assertTrue(retry["verification_required"])
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        self.assertEqual(self.post("/api/email/verify",
            {"challenge": retry["challenge"], "code": sent[-1][1]}).status_code, 200)
        self.assertEqual(self.client.get("/api/me").status_code, 200)
        with patch.object(mailer, "configured", return_value=True), \
             patch.object(mailer, "send_code", side_effect=lambda *args: sent.append(args)), \
             patch.object(mailer, "send_notice"):
            forgot = self.post("/api/password/forgot", {"email": "member@example.test"}).json
            self.assertEqual(self.post("/api/password/reset", {"challenge": forgot["challenge"],
                             "code": sent[-1][1], "password": "New-strong-password-123"}).status_code, 200)
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_idempotency_and_friends_notification_legacy(self):
        self.assertEqual(self.post("/api/login", {"username": "member", "password": "Member-password-12345"}).status_code, 200)
        with connect(self.db) as db:
            db.execute("INSERT INTO api_keys(user_id,name,prefix,key_hash,created_at) VALUES(?,?,?,?,?)",
                       (2, "watch", "pg_", hashlib.sha256(b"test-key").hexdigest(), "2026-11-24T00:00:00"))
            code = db.execute("SELECT friend_code FROM users WHERE id=1").fetchone()[0]
        for duplicate in (False, True):
            response = self.client.post("/api/v1/entries", json={"date": today_utc().isoformat(),
                "steps": 100, "client_id": "sample-123"}, headers={"Authorization": "Bearer test-key"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(bool(response.json.get("duplicate")), duplicate)
        self.assertEqual(self.post("/api/friends", {"code": code}).status_code, 200)
        with connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM entries WHERE client_id='sample-123'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT type FROM notifications ORDER BY id DESC LIMIT 1").fetchone()[0],
                             "friend_request")

    def test_deleted_audit_cannot_leak_after_id_reuse(self):
        self.assertEqual(self.post("/api/login", {"username": "member", "password": "Member-password-12345"}).status_code, 200)
        self.assertEqual(self.post("/api/account/delete", {"password": "Member-password-12345"}).status_code, 200)
        with connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_log WHERE user_id=2 OR actor_id=2").fetchone()[0], 0)
            db.execute("INSERT INTO users(name,username,password_hash,created_at) VALUES(?,?,?,?)",
                       ("New user", "newuser", generate_password_hash("New-password-1234"), "2026-11-24T10:00:00"))
            db.execute("UPDATE users SET consent_at=? WHERE username='newuser'", ("2026-11-24T10:00:00",))
        self.assertEqual(self.post("/api/login", {"username": "newuser", "password": "New-password-1234"}).status_code, 200)
        self.assertEqual(self.client.get("/api/account/audit").json["events"], [])

    def test_exhausted_code_does_not_remove_login_marker(self):
        sent = []
        with patch.object(mailer, "configured", return_value=True), \
             patch.object(mailer, "send_code", side_effect=lambda *args: sent.append(args)), \
             patch.object(api.secrets, "randbelow", return_value=0):
            challenge = self.post("/api/login", {
                "username": "member", "password": "Member-password-12345"}).json["challenge"]
        for _ in range(5):
            self.post("/api/email/verify", {"challenge": challenge, "code": "999999"})
        with connect(self.db) as db:
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM email_challenges WHERE purpose='login' AND user_id=2").fetchone())
        with patch.object(mailer, "configured", return_value=True), \
             patch.object(mailer, "send_code", side_effect=lambda *args: sent.append(args)), \
             patch.object(api.secrets, "randbelow", return_value=4):
            response = self.post("/api/login", {
                "username": "member", "password": "Member-password-12345"})
        self.assertTrue(response.json["verification_required"])

    def test_private_history_is_scoped_to_user(self):
        member = self.app.test_client()
        admin = self.app.test_client()
        self.assertEqual(self.post("/api/login", {"username": "member", "password": "Member-password-12345"},
                                   client=member).status_code, 200)
        self.assertEqual(self.post("/api/entries", {"date": today_utc().isoformat(), "steps": 9200},
                                   client=member).status_code, 200)
        self.assertEqual(self.post("/api/login", {"username": "admin",
                         "password": "test-admin-password-only-not-production-123"},
                         client=admin).status_code, 200)
        self.post("/api/account/consent", {"accept": True}, client=admin)
        self.assertEqual(admin.get("/api/history").json["items"], [])
        self.assertEqual(len(member.get("/api/history").json["items"]), 1)

    def test_date_utc_even_with_server_timezone(self):
        with patch("pulseguard.db.datetime") as dt:
            dt.now.return_value = datetime(2026, 11, 1, 23, 30, tzinfo=timezone.utc)
            self.assertEqual(today_utc().isoformat(), "2026-11-01")


if __name__ == "__main__":
    unittest.main()
