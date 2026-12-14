"""SQLite persistence. All user-owned rows carry user_id and every query filters on it."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from app import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
    lang TEXT NOT NULL DEFAULT 'ar' CHECK(lang IN ('ar','en')),
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    score INTEGER NOT NULL CHECK(score BETWEEN 0 AND 100),
    risk TEXT NOT NULL,
    findings TEXT NOT NULL,
    recommendations TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assess_user ON assessments(user_id, kind, id);
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    label TEXT NOT NULL,
    answers TEXT NOT NULL,
    score INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    handles TEXT NOT NULL,          -- JSON {platform: handle}
    official_urls TEXT NOT NULL,    -- JSON [url]
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS impersonation_cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    suspect TEXT NOT NULL,          -- JSON snapshot of what the user reported
    score INTEGER NOT NULL,
    signals TEXT NOT NULL,          -- JSON list of coded items
    evidence_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reported','resolved','dismissed')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed')),
    done_steps TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    closed_at TEXT
);
CREATE TABLE IF NOT EXISTS awareness_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scenario_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    correct INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    score INTEGER NOT NULL,
    domains TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    level TEXT NOT NULL,
    code TEXT NOT NULL,
    params TEXT NOT NULL DEFAULT '{}',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feedback_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,   -- erasing the account erases the report
    text_scrubbed TEXT NOT NULL,                                       -- PII-scrubbed server-side; raw text is never stored
    text_hash TEXT NOT NULL,                                           -- leakage key (see dataset_utils.leak_key)
    lang TEXT NOT NULL CHECK(lang IN ('ar','en')),
    model_score INTEGER NOT NULL,
    model_label TEXT NOT NULL CHECK(model_label IN ('phishing','legitimate')),
    user_label TEXT NOT NULL CHECK(user_label IN ('phishing','legitimate')),
    consent INTEGER NOT NULL CHECK(consent = 1),
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
    reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    review_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    UNIQUE(user_id, text_hash)
);
CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback_reports(status, id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


def dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def loads(text: str):
    return json.loads(text) if text else None


# ---------------------------------------------------------------- audit / notifications
def audit(user_id, action: str, detail: str = "") -> None:
    with connect() as c:
        c.execute("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                  (user_id, action, detail[:300], now()))


def notify(user_id: int, level: str, code: str, params: dict | None = None) -> None:
    with connect() as c:
        c.execute("INSERT INTO notifications(user_id,level,code,params,created_at) VALUES(?,?,?,?,?)",
                  (user_id, level, code, dumps(params or {}), now()))


# ---------------------------------------------------------------- assessments
def save_assessment(user_id, kind, subject, score, risk, findings, recs, details=None) -> int:
    with connect() as c:
        cur = c.execute(
            """INSERT INTO assessments(user_id,kind,subject,score,risk,findings,recommendations,details,created_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (user_id, kind, subject[:200], score, risk, dumps(findings), dumps(recs),
             dumps(details or {}), now()))
        return int(cur.lastrowid)


def get_assessment(user_id: int, assessment_id: int):
    with connect() as c:
        return c.execute("SELECT * FROM assessments WHERE id=? AND user_id=?",
                         (assessment_id, user_id)).fetchone()


def list_assessments(user_id: int, limit: int = 50, kind: str | None = None):
    q, args = "SELECT * FROM assessments WHERE user_id=?", [user_id]
    if kind:
        q += " AND kind=?"
        args.append(kind)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with connect() as c:
        return c.execute(q, args).fetchall()


def latest_by_kind(user_id: int, kind: str, n: int = 1):
    return list_assessments(user_id, n, kind)
