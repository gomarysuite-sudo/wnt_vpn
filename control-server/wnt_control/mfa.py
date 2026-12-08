"""TOTP enrollment, encrypted storage and atomic replay-resistant verification."""
import os
import secrets
import time

import pyotp
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, select

from .db import AuthSession, User, hasher


class Mfa:
    def __init__(self, key=None, *, clock=time.time):
        key = key if key is not None else os.environ.get("WNT_MFA_ENCRYPTION_KEY")
        if not key:
            raise ValueError("Set WNT_MFA_ENCRYPTION_KEY to a persistent Fernet key")
        try:
            self.fernet = Fernet(key)
        except (ValueError, TypeError):
            raise ValueError("WNT_MFA_ENCRYPTION_KEY is not a valid Fernet key") from None
        self.clock = clock

    def encrypt(self, secret):
        return self.fernet.encrypt(secret.encode("ascii")).decode("ascii")

    def decrypt(self, ciphertext):
        try:
            return self.fernet.decrypt(ciphertext.encode("ascii")).decode("ascii")
        except (InvalidToken, ValueError):
            return None

    def valid_step(self, ciphertext, code, last_step):
        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
            return None
        secret = self.decrypt(ciphertext)
        if not secret:
            return None
        current = int(self.clock()) // 30
        totp = pyotp.TOTP(secret, digits=6, interval=30)
        for step in (current, current - 1, current + 1):
            if step > last_step and step >= 0 and secrets.compare_digest(totp.at(step * 30), code):
                return step
        return None


def enroll_admin(db, mfa, username, password, code, *, secret):
    """Offline-only enrollment after verifying the existing admin password and TOTP."""
    with db.session.begin() as s:
        user = s.scalar(select(User).where(User.username == username.lower(), User.role == "admin"))
        if not user or not user.enabled or user.totp_secret is not None:
            raise ValueError("Administrator unavailable or MFA already enrolled")
        try:
            verified = hasher.verify(user.password_hash, password)
        except (VerificationError, InvalidHashError):
            verified = False
        if not verified:
            raise ValueError("Invalid administrator credentials")
        encrypted = mfa.encrypt(secret)
        step = mfa.valid_step(encrypted, code, -1)
        if step is None:
            raise ValueError("Invalid authenticator code")
        user.totp_secret = encrypted
        user.totp_last_step = step
        s.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
        return user.id
