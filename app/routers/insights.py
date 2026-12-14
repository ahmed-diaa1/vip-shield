"""Composite risk, assessment history, reports, notifications and the admin console."""
from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse

from app import config, db
from app.deps import Admin, ApiError, Lang, User
from app.i18n import t
from app.schemas import UserPatchIn
from app.services import reports
from app.services import risk as risk_engine
from app.services.common import render

router = APIRouter(prefix="/api")


@router.get("/health", tags=["system"])
def health():
    return {"status": "ok", "product": "VIP Shield", "version": config.VERSION}


# ----------------------------------------------------------------- risk
@router.get("/risk/summary", tags=["risk"])
def risk_summary(user: User, lang: Lang):
    s = risk_engine.summary(user["id"])
    s["priorities"] = [{**p, "text": t(p["code"], lang, **p.get("params", {})),
                        "domain_label": t("domain." + p["domain"], lang)} for p in s["priorities"]]
    for d in s["domains"]:
        d["label"] = t("domain." + d["key"], lang)
    if s["before_after"]:
        for d in s["before_after"]["domains"]:
            d["label"] = t("domain." + d["key"], lang)
    return s


@router.get("/risk/report", response_class=HTMLResponse, tags=["risk"])
def risk_report(user: User, lang: Lang):
    s = risk_engine.compute(user["id"])
    recent = [{"created_at": r["created_at"], "kind": r["kind"], "risk": r["risk"], "score": r["score"]}
              for r in db.list_assessments(user["id"], 15)]
    return reports.risk_report(s, user["name"], recent, lang)


# ----------------------------------------------------------------- assessments
def _assessment_out(r, lang: str) -> dict:
    return {"id": r["id"], "kind": r["kind"], "kind_label": t("kind." + r["kind"], lang),
            "subject": r["subject"], "score": r["score"], "risk": r["risk"], "created_at": r["created_at"],
            "findings": render(db.loads(r["findings"]), lang),
            "recommendations": render(db.loads(r["recommendations"]), lang)}


@router.get("/assessments", tags=["assessments"])
def assessments(user: User, lang: Lang, limit: int = Query(default=50, ge=1, le=100), kind: str | None = None):
    return [_assessment_out(r, lang) for r in db.list_assessments(user["id"], limit, kind)]


@router.get("/report/{assessment_id}", tags=["assessments"])
def report_json(assessment_id: int, user: User, lang: Lang):
    row = db.get_assessment(user["id"], assessment_id)
    if not row:
        raise ApiError(404, "err.not_found")
    out = _assessment_out(row, lang)
    out.update({"product": "VIP Shield", "limitations": t("report.limits", lang)})
    return out


@router.get("/report/{assessment_id}/html", response_class=HTMLResponse, tags=["assessments"])
def report_html(assessment_id: int, user: User, lang: Lang):
    row = db.get_assessment(user["id"], assessment_id)
    if not row:
        raise ApiError(404, "err.not_found")
    data = {"id": row["id"], "kind": row["kind"], "subject": row["subject"], "score": row["score"],
            "risk": row["risk"], "created_at": row["created_at"],
            "findings": db.loads(row["findings"]), "recommendations": db.loads(row["recommendations"])}
    return reports.assessment_report(data, user["name"], lang)


# ----------------------------------------------------------------- notifications
@router.get("/notifications", tags=["notifications"])
def notifications(user: User, lang: Lang, unread_only: bool = False):
    q = "SELECT * FROM notifications WHERE user_id=?" + (" AND is_read=0" if unread_only else "") + " ORDER BY id DESC LIMIT 50"
    with db.connect() as c:
        rows = c.execute(q, (user["id"],)).fetchall()
    out = []
    for r in rows:
        params = db.loads(r["params"])
        if "kind" in params:  # stored as a stable key; localize at read time
            params["kind"] = t("kind." + params["kind"], lang)
        out.append({"id": r["id"], "level": r["level"], "read": bool(r["is_read"]), "created_at": r["created_at"],
                    "text": t(r["code"], lang, **params)})
    return out


@router.post("/notifications/read", tags=["notifications"])
def mark_read(user: User):
    with db.connect() as c:
        c.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (user["id"],))
    return {"ok": True}


# ----------------------------------------------------------------- admin
@router.get("/admin/stats", tags=["admin"])
def admin_stats(admin: Admin):
    """Aggregate counts only: administrators never see users' assessment contents."""
    with db.connect() as c:
        q = lambda sql: c.execute(sql).fetchall()  # noqa: E731
        users = q("SELECT COUNT(*) n, SUM(is_active) a FROM users")[0]
        by_kind = {r["kind"]: r["n"] for r in q("SELECT kind, COUNT(*) n FROM assessments GROUP BY kind")}
        by_risk = {r["risk"]: r["n"] for r in q("SELECT risk, COUNT(*) n FROM assessments GROUP BY risk")}
        inc = {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) n FROM incidents GROUP BY status")}
        cases = q("SELECT COUNT(*) n FROM impersonation_cases")[0]["n"]
    return {"users": users["n"], "active_users": users["a"] or 0, "assessments_by_kind": by_kind,
            "assessments_by_risk": by_risk, "incidents": inc, "impersonation_cases": cases}


@router.get("/admin/users", tags=["admin"])
def admin_users(admin: Admin):
    with db.connect() as c:
        rows = c.execute("SELECT id,email,name,role,lang,is_active,created_at FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@router.patch("/admin/users/{user_id}", tags=["admin"])
def admin_patch_user(user_id: int, p: UserPatchIn, admin: Admin):
    if user_id == admin["id"]:
        raise ApiError(422, "auth.forbidden")
    with db.connect() as c:
        cur = c.execute("UPDATE users SET is_active=? WHERE id=?", (int(p.is_active), user_id))
        if cur.rowcount == 0:
            raise ApiError(404, "err.not_found")
    db.audit(admin["id"], "admin.user_active", f"user={user_id} active={p.is_active}")
    return {"id": user_id, "is_active": p.is_active}


@router.get("/admin/audit", tags=["admin"])
def admin_audit(admin: Admin, limit: int = Query(default=100, ge=1, le=500)):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]
