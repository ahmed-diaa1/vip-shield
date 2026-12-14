"""Password hashing, JWT tokens and a tiny in-memory rate limiter (stdlib + PyJWT)."""
import hashlib
import hmac
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import jwt

from app import config

_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


_COMMON = {"password", "1234567890", "qwertyuiop", "password123", "iloveyou12", "0123456789",
           "admin12345", "letmein123", "welcome123", "p@ssw0rd123"}


def password_problems(password: str, email: str = "") -> list[str]:
    """Return a list of i18n codes describing why a password is rejected (empty = OK)."""
    problems = []
    if len(password) < config.MIN_PASSWORD_LENGTH:
        problems.append("auth.pw_short")
    if password.lower() in _COMMON or len(set(password)) < 5:
        problems.append("auth.pw_common")
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        problems.append("auth.pw_mix")
    local = email.split("@")[0].lower()
    if local and len(local) >= 4 and local in password.lower():
        problems.append("auth.pw_email")
    return problems


def create_token(user_id: int, role: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(minutes=config.TOKEN_TTL_MINUTES)
    return jwt.encode({"sub": str(user_id), "role": role, "exp": exp}, config.secret_key(), algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, config.secret_key(), algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


class RateLimiter:
    """Sliding-window limiter keyed by (bucket, client). Process-local: use Redis when scaling out."""

    def __init__(self):
        self.hits: dict[tuple, deque] = defaultdict(deque)

    def allow(self, bucket: str, client: str, limit: int, window: int) -> bool:
        q = self.hits[(bucket, client)]
        t = time.monotonic()
        while q and t - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(t)
        return True

    def reset(self):
        self.hits.clear()


limiter = RateLimiter()
