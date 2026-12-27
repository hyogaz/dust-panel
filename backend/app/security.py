from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import jwt

from .config import Settings

PBKDF2_ITERATIONS = 600_000


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}"


def verify_password(password: str, settings: Settings) -> bool:
    if settings.app_password_hash:
        try:
            scheme, iterations_raw, salt_raw, digest_raw = settings.app_password_hash.split("$", 3)
            if scheme != "pbkdf2_sha256":
                return False
            iterations = int(iterations_raw)
            salt = base64.urlsafe_b64decode(salt_raw.encode())
            expected = base64.urlsafe_b64decode(digest_raw.encode())
        except (ValueError, TypeError):
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
        return hmac.compare_digest(actual, expected)
    if settings.app_password:
        return hmac.compare_digest(password, settings.app_password)
    return False


def auth_configured(settings: Settings) -> bool:
    return bool(
        settings.app_username
        and (settings.app_password_hash or settings.app_password)
        and settings.jwt_secret
    )


def create_access_token(settings: Settings) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": settings.app_username,
        "iss": "dust-panel",
        "iat": now,
        "exp": now + timedelta(seconds=settings.jwt_expires_seconds),
        "jti": secrets.token_hex(16),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def verify_access_token(token: str, settings: Settings) -> bool:
    if not token or not settings.jwt_secret:
        return False
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer="dust-panel",
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError:
        return False
    return hmac.compare_digest(str(payload.get("sub", "")), settings.app_username)


class LoginRateLimiter:
    def __init__(self, limit: int, window_seconds: int) -> None:
        self.limit = max(1, limit)
        self.window_seconds = max(1, window_seconds)
        self._attempts: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        attempts = self._attempts[key]
        while attempts and attempts[0] <= now - self.window_seconds:
            attempts.popleft()
        if len(attempts) >= self.limit:
            return False
        attempts.append(now)
        return True
