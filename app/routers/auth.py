import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter

from app import config, db, security
from app.deps import ApiError, Lang, User, limited, msg
from app.schemas import DeleteAccountIn, LoginIn, ProfilePatch, RegisterIn

router = APIRouter(prefix="/api", tags=["auth"])
_DUMMY_HASH = security.hash_password("dummy-password-for-timing")


def public_user(u) -> dict:
    return {"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"], "lang": u["lang"]}


@router.post("/auth/register", status_code=201, dependencies=[limited("auth", config.RATE_AUTH)])
def register(p: RegisterIn, lang: Lang):
    problems = security.password_problems(p.password, p.email)
    if problems:
        raise ApiError(422, problems[0])
    role = "admin" if config.ADMIN_EMAIL and p.email == config.ADMIN_EMAIL else "user"
    try:
        with db.connect() as c:
            cur = c.execute("INSERT INTO users(email,name,pw_hash,role,lang,created_at) VALUES(?,?,?,?,?,?)",
                            (p.email, p.name, security.hash_password(p.password), role, p.lang, db.now()))
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        raise ApiError(409, "auth.exists")
    db.audit(uid, "user.register")
    with db.connect() as c:
        user = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return {"token": security.create_token(uid, role), "user": public_user(user)}


@router.post("/auth/login", dependencies=[limited("auth", config.RATE_AUTH)])
def login(p: LoginIn, lang: Lang):
    with db.connect() as c:
        user = c.execute("SELECT * FROM users WHERE email=?", (p.email,)).fetchone()
    if user is None:
        security.verify_password(p.password, _DUMMY_HASH)  # equalize timing
        raise ApiError(401, "auth.invalid")
    now = datetime.now(timezone.utc)
    if user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > now:
        raise ApiError(423, "auth.locked")
    if not security.verify_password(p.password, user["pw_hash"]):
        fails = user["failed_logins"] + 1
        locked = None
        if fails >= config.MAX_FAILED_LOGINS:
            locked, fails = (now + timedelta(minutes=config.LOCKOUT_MINUTES)).isoformat(), 0
            db.audit(user["id"], "user.locked")
        with db.connect() as c:
            c.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (fails, locked, user["id"]))
        raise ApiError(401, "auth.invalid")
    if not user["is_active"]:
        raise ApiError(403, "auth.disabled")
    with db.connect() as c:
        c.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (user["id"],))
    db.audit(user["id"], "user.login")
    return {"token": security.create_token(user["id"], user["role"]), "user": public_user(user)}


@router.get("/me")
def me(user: User):
    return public_user(user)


@router.patch("/me")
def update_me(p: ProfilePatch, user: User):
    with db.connect() as c:
        if p.name:
            c.execute("UPDATE users SET name=? WHERE id=?", (p.name, user["id"]))
        if p.lang:
            c.execute("UPDATE users SET lang=? WHERE id=?", (p.lang, user["id"]))
        row = c.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
    return public_user(row)


@router.delete("/me")
def delete_me(p: DeleteAccountIn, user: User, lang: Lang):
    """Right to erasure: removes the account and everything attached to it."""
    if not security.verify_password(p.password, user["pw_hash"]):
        raise ApiError(401, "auth.invalid")
    with db.connect() as c:
        c.execute("DELETE FROM users WHERE id=?", (user["id"],))
    db.audit(user["id"], "user.deleted")
    return {"deleted": True}


@router.get("/me/export")
def export_me(user: User):
    """Right of access: everything the system stores about the caller (no password hash)."""
    out = {"user": public_user(user)}
    tables = ["assessments", "accounts", "identities", "impersonation_cases", "incidents",
              "awareness_attempts", "risk_snapshots", "notifications", "feedback_reports"]
    with db.connect() as c:
        for tbl in tables:
            out[tbl] = [dict(r) for r in c.execute(f"SELECT * FROM {tbl} WHERE user_id=?", (user["id"],))]
    return out
