"""User-reported model errors -> reviewed -> training data.

Flow:  preview (user sees scrubbed text) -> submit (consent, server re-scrubs) -> admin review ->
       approved rows exported by scripts/merge_feedback.py into data/real/feedback_train.csv.
Guarantees: raw text is never stored; account erasure cascades; exports carry no user id;
approved reports can never enter the frozen test set (merge script checks the manifest hashes).
"""
from app import config, db
from app.deps import ApiError
from app.services import phishing
from app.services.dataset_utils import detect_lang, leak_key, scrub_pii

MIN_CLEAN_CHARS = 8


def preview(text: str) -> dict:
    clean, redactions = scrub_pii(text)
    return {"scrubbed": clean, "redactions": redactions}


def submit(user_id: int, text: str, user_label: str, consent: bool) -> dict:
    if not consent:
        raise ApiError(422, "feedback.consent_required")
    clean, redactions = scrub_pii(text)
    if len(clean) < MIN_CLEAN_CHARS:
        raise ApiError(422, "feedback.too_short")
    res = phishing.analyze_message(clean, explain=False)       # score what the user will actually share
    model_label = "phishing" if res["score"] >= config.FLAG_THRESHOLD else "legitimate"
    key = leak_key(clean)
    with db.connect() as c:
        if c.execute("SELECT 1 FROM feedback_reports WHERE user_id=? AND text_hash=?", (user_id, key)).fetchone():
            raise ApiError(409, "feedback.duplicate")
        cur = c.execute(
            """INSERT INTO feedback_reports(user_id,text_scrubbed,text_hash,lang,model_score,model_label,
               user_label,consent,created_at) VALUES(?,?,?,?,?,?,?,1,?)""",
            (user_id, clean, key, detect_lang(clean), res["score"], model_label, user_label, db.now()))
        rid = int(cur.lastrowid)
    db.audit(user_id, "feedback.submit", f"id={rid} model={model_label} user={user_label}")
    return {"id": rid, "status": "pending", "model_label": model_label, "user_label": user_label,
            "is_disagreement": model_label != user_label, "redactions": redactions}


def mine(user_id: int) -> list[dict]:
    with db.connect() as c:
        rows = c.execute("""SELECT id,text_scrubbed,model_label,user_label,status,created_at
                            FROM feedback_reports WHERE user_id=? ORDER BY id DESC LIMIT 100""", (user_id,)).fetchall()
    return [dict(r) for r in rows]


def pending(status: str = "pending", limit: int = 100) -> list[dict]:
    """Reviewer queue. Deliberately omits user_id/email: reviewers judge the text, not the reporter."""
    with db.connect() as c:
        rows = c.execute("""SELECT id,text_scrubbed,lang,model_score,model_label,user_label,status,review_note,created_at
                            FROM feedback_reports WHERE status=? ORDER BY id LIMIT ?""", (status, limit)).fetchall()
    return [dict(r) for r in rows]


def review(report_id: int, reviewer_id: int, decision: str, note: str) -> dict:
    status = "approved" if decision == "approve" else "rejected"
    with db.connect() as c:
        row = c.execute("SELECT status FROM feedback_reports WHERE id=?", (report_id,)).fetchone()
        if row is None:
            raise ApiError(404, "err.not_found")
        if row["status"] != "pending":
            raise ApiError(409, "feedback.already_reviewed")
        c.execute("UPDATE feedback_reports SET status=?, reviewer_id=?, review_note=?, reviewed_at=? WHERE id=?",
                  (status, reviewer_id, note, db.now(), report_id))
    db.audit(reviewer_id, "feedback.review", f"id={report_id} {status}")
    return {"id": report_id, "status": status}


def approved_rows(db_path=None) -> list[dict]:
    """Approved reports as training rows (no user id)."""
    with db.connect() as c:
        rows = c.execute("""SELECT id,text_scrubbed,user_label,lang,text_hash FROM feedback_reports
                            WHERE status='approved' ORDER BY id""").fetchall()
    return [{"text": r["text_scrubbed"], "label": r["user_label"], "lang": r["lang"], "source": "user_feedback",
             "group": "fb" + r["text_hash"][:12], "dialect": "", "leak_key": r["text_hash"]} for r in rows]


def stats() -> dict:
    with db.connect() as c:
        by = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM feedback_reports GROUP BY status")}
        dis = c.execute("SELECT COUNT(*) n FROM feedback_reports WHERE model_label<>user_label").fetchone()["n"]
    return {"by_status": by, "disagreements": dis}
