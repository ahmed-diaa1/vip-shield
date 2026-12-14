"""FastAPI dependencies: errors, language, authentication, authorization, rate limiting."""
from datetime import datetime, timezone
from typing import Annotated

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app import db, security
from app.i18n import t

bearer = HTTPBearer(auto_error=False)


class ApiError(Exception):
    """Raised with an i18n code; rendered in the caller's language by the handler in main.py."""

    def __init__(self, status: int, code: str, **params):
        self.status, self.code, self.params = status, code, params


def get_lang(request: Request, lang: Annotated[str | None, Query(pattern="^(ar|en)$")] = None) -> str:
    if lang:
        return lang
    header = request.headers.get("accept-language", "")
    return "ar" if header.lower().startswith("ar") else "en"


Lang = Annotated[str, Depends(get_lang)]


def current_user(creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if creds is None:
        raise ApiError(401, "auth.unauth")
    payload = security.decode_token(creds.credentials)
    if not payload:
        raise ApiError(401, "auth.unauth")
    with db.connect() as c:
        user = c.execute("SELECT * FROM users WHERE id=?", (int(payload["sub"]),)).fetchone()
    if user is None:
        raise ApiError(401, "auth.unauth")
    if not user["is_active"]:
        raise ApiError(403, "auth.disabled")
    return user


User = Annotated[object, Depends(current_user)]


def require_admin(user: Annotated[object, Depends(current_user)]):
    if user["role"] != "admin":
        raise ApiError(403, "auth.forbidden")
    return user


Admin = Annotated[object, Depends(require_admin)]


def limited(bucket: str, spec: tuple[int, int]):
    def dep(request: Request):
        client = request.client.host if request.client else "unknown"
        if not security.limiter.allow(bucket, client, *spec):
            raise ApiError(429, "err.rate")
    return Depends(dep)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def msg(code: str, lang: str, **params) -> str:
    return t(code, lang, **params)
