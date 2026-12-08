"""SMTP transport and encrypted admin-managed mailbox credentials."""
import base64
import hashlib
import secrets
import smtplib
import ssl
from email.message import EmailMessage

from cryptography.fernet import Fernet
from flask import current_app

from .db import get_db

SENDER = "no-reply@pulseguard-technologies.nl"


def cipher():
    key = hashlib.sha256(b"pulseguard.smtp.v1:" + current_app.secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def settings(connection=None):
    db = connection or get_db()
    return db.execute("SELECT * FROM mail_settings WHERE id=1").fetchone()


def configured(connection=None):
    row = settings(connection)
    return bool(row and row["password_ciphertext"] and row["host"])


# Do not permit SMTP credentials to be sent to an arbitrary host.
ALLOWED_SMTP_HOSTS = {"mail.pulseguard-technologies.nl", "mail.zxcs.nl"}

def send_notice(recipient, subject, body):
    row = settings()
    if not row or row["host"] not in ALLOWED_SMTP_HOSTS:
        raise RuntimeError("smtp_host_not_allowed")
    password = cipher().decrypt(row["password_ciphertext"].encode()).decode()
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = SENDER, recipient, subject
    msg.set_content(body)
    context = ssl.create_default_context()
    smtp = (smtplib.SMTP_SSL(row["host"], 465, timeout=10, context=context) if row["port"] == 465
            else smtplib.SMTP(row["host"], 587, timeout=10))
    with smtp:
        if row["port"] == 587:
            smtp.starttls(context=context)
        smtp.login(SENDER, password)
        smtp.send_message(msg)


def send_code(recipient, code, purpose):
    row = settings()
    if not row or row["host"] not in ALLOWED_SMTP_HOSTS or not row["password_ciphertext"]:
        raise RuntimeError("mail_not_configured")
    password = cipher().decrypt(row["password_ciphertext"].encode()).decode()
    msg = EmailMessage()
    msg["From"] = SENDER
    msg["To"] = recipient
    msg["Subject"] = "PulseGuard - verification code"
    msg.set_content(
        f"Your PulseGuard {purpose} code is {code}.\n"
        "It expires in 10 minutes. If you did not request it, ignore this email.\n"
        "Never give this code to anyone."
    )
    context = ssl.create_default_context()
    if row["port"] == 465:
        smtp = smtplib.SMTP_SSL(row["host"], 465, timeout=10, context=context)
    else:
        smtp = smtplib.SMTP(row["host"], 587, timeout=10)
    with smtp:
        if row["port"] == 587:
            smtp.starttls(context=context)
        smtp.login(SENDER, password)
        smtp.send_message(msg)


def new_code():
    return f"{secrets.randbelow(1000000):06d}"
