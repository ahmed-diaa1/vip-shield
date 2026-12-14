"""Identity monitoring, incident response and the awareness simulator."""
import json

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from app import config, db
from app.deps import ApiError, Lang, User, limited
from app.i18n import t
from app.schemas import (AnswerIn, CaseStatusIn, IdentityIn, IncidentIn, StepIn, SuspectIn)
from app.services import awareness, identity, incident, phishing, reports
from app.services import risk as risk_engine
from app.services.common import render, risk_level

router = APIRouter(prefix="/api", dependencies=[limited("scan", config.RATE_SCAN)])


# ===================================================================== identity
def _identity_row(user_id: int, identity_id: int):
    with db.connect() as c:
        row = c.execute("SELECT * FROM identities WHERE id=? AND user_id=?", (identity_id, user_id)).fetchone()
    if not row:
        raise ApiError(404, "err.not_found")
    return row


def _identity_out(r) -> dict:
    return {"id": r["id"], "display_name": r["display_name"], "handles": db.loads(r["handles"]),
            "official_urls": db.loads(r["official_urls"]), "created_at": r["created_at"]}


@router.post("/identities", status_code=201, tags=["identity"])
def create_identity(p: IdentityIn, user: User):
    with db.connect() as c:
        n = c.execute("SELECT COUNT(*) n FROM identities WHERE user_id=?", (user["id"],)).fetchone()["n"]
        if n >= 5:
            raise ApiError(422, "err.limit")
        cur = c.execute("INSERT INTO identities(user_id,display_name,handles,official_urls,created_at) VALUES(?,?,?,?,?)",
                        (user["id"], p.display_name, db.dumps(p.handles), db.dumps(p.official_urls), db.now()))
        row = c.execute("SELECT * FROM identities WHERE id=?", (cur.lastrowid,)).fetchone()
    risk_engine.snapshot(user["id"])
    return _identity_out(row)


@router.get("/identities", tags=["identity"])
def list_identities(user: User):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM identities WHERE user_id=? ORDER BY id", (user["id"],)).fetchall()
    return [_identity_out(r) for r in rows]


@router.delete("/identities/{identity_id}", tags=["identity"])
def delete_identity(identity_id: int, user: User):
    _identity_row(user["id"], identity_id)
    with db.connect() as c:
        c.execute("DELETE FROM identities WHERE id=? AND user_id=?", (identity_id, user["id"]))
    return {"deleted": True}


@router.post("/identity/check", tags=["identity"])
def check_suspect(p: SuspectIn, user: User, lang: Lang):
    ident = _identity_row(user["id"], p.identity_id)
    official = {"display_name": ident["display_name"], "handles": db.loads(ident["handles"]),
                "official_urls": db.loads(ident["official_urls"])}
    plat = p.platform.lower()
    suspect = {**p.model_dump(exclude={"identity_id"}), "platform": plat}
    bio_score = phishing.analyze_message(p.bio)["score"] if len(p.bio) >= 5 else 0
    score, signals, recs = identity.assess_suspect(official, suspect, bio_score)
    created = db.now()
    payload = {"official": official, "suspect": suspect, "signals": [s.to_stored() for s in signals],
               "score": score, "created_at": created, "tool": "VIP Shield " + config.VERSION}
    digest = identity.evidence_hash(payload)
    with db.connect() as c:
        cur = c.execute("""INSERT INTO impersonation_cases(user_id,identity_id,platform,suspect,score,signals,evidence_hash,created_at)
                           VALUES(?,?,?,?,?,?,?,?)""",
                        (user["id"], ident["id"], plat, db.dumps(payload), score,
                         db.dumps([s.to_stored() for s in signals]), digest, created))
        case_id = cur.lastrowid
    if score >= 35:
        db.notify(user["id"], "high" if score >= 70 else "medium", "notif.impersonation",
                  {"name": ident["display_name"], "platform": plat, "score": score})
    comp = risk_engine.snapshot(user["id"])
    return {"case_id": case_id, "score": score, "risk": risk_level(score), "evidence_hash": digest,
            "findings": render([s.to_stored() for s in signals], lang),
            "recommendations": render([r.to_stored() for r in recs], lang),
            "composite": {"score": comp["score"], "risk": comp["risk"]},
            "limitations": "Based only on the details you entered; no platform was queried or crawled. "
                           "A high score is a reason to verify, not proof of impersonation."}


def _case_out(r, lang: str) -> dict:
    return {"id": r["id"], "identity_id": r["identity_id"], "platform": r["platform"], "score": r["score"],
            "risk": risk_level(r["score"]), "status": r["status"], "created_at": r["created_at"],
            "evidence_hash": r["evidence_hash"],
            "signals": render(db.loads(r["signals"]), lang),
            "suspect_handle": (db.loads(r["suspect"])["suspect"].get("handle") or "")}


@router.get("/identity/cases", tags=["identity"])
def list_cases(user: User, lang: Lang):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM impersonation_cases WHERE user_id=? ORDER BY id DESC LIMIT 100",
                         (user["id"],)).fetchall()
    return [_case_out(r, lang) for r in rows]


def _case_row(user_id: int, case_id: int):
    with db.connect() as c:
        row = c.execute("SELECT * FROM impersonation_cases WHERE id=? AND user_id=?", (case_id, user_id)).fetchone()
    if not row:
        raise ApiError(404, "err.not_found")
    return row


@router.patch("/identity/cases/{case_id}", tags=["identity"])
def set_case_status(case_id: int, p: CaseStatusIn, user: User, lang: Lang):
    _case_row(user["id"], case_id)
    with db.connect() as c:
        c.execute("UPDATE impersonation_cases SET status=? WHERE id=? AND user_id=?", (p.status, case_id, user["id"]))
    risk_engine.snapshot(user["id"])
    return _case_out(_case_row(user["id"], case_id), lang)


@router.get("/identity/cases/{case_id}/verify", tags=["identity"])
def verify_case(case_id: int, user: User):
    """Recompute the SHA-256 of the stored evidence snapshot and compare it with the sealed hash."""
    row = _case_row(user["id"], case_id)
    ok = identity.evidence_hash(db.loads(row["suspect"])) == row["evidence_hash"]
    return {"case_id": case_id, "intact": ok, "evidence_hash": row["evidence_hash"]}


@router.get("/identity/cases/{case_id}/report", response_class=HTMLResponse, tags=["identity"])
def case_report(case_id: int, user: User, lang: Lang):
    row = _case_row(user["id"], case_id)
    ident = _identity_row(user["id"], row["identity_id"])
    payload = db.loads(row["suspect"])
    case = {"id": row["id"], "platform": row["platform"], "score": row["score"], "status": row["status"],
            "created_at": row["created_at"], "evidence_hash": row["evidence_hash"],
            "signals": db.loads(row["signals"]),
            "payload_json": json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True)}
    return reports.case_report(case, ident["display_name"], lang)


# ===================================================================== incidents
def _incident_out(r, lang: str) -> dict:
    done = db.loads(r["done_steps"])
    steps = [{**s, "text": t(s["code"], lang), "done": s["id"] in done} for s in incident.playbook(r["type"])]
    return {"id": r["id"], "type": r["type"], "type_label": t("inc.type." + r["type"], lang),
            "platform": r["platform"], "notes": r["notes"], "status": r["status"],
            "created_at": r["created_at"], "closed_at": r["closed_at"], "steps": steps,
            "progress": incident.progress(r["type"], done)}


def _inc_row(user_id: int, inc_id: int):
    with db.connect() as c:
        row = c.execute("SELECT * FROM incidents WHERE id=? AND user_id=?", (inc_id, user_id)).fetchone()
    if not row:
        raise ApiError(404, "err.not_found")
    return row


@router.get("/incidents/types", tags=["incidents"])
def incident_types(lang: Lang):
    return [{"type": k, "label": t("inc.type." + k, lang), "steps": len(v)} for k, v in incident.PLAYBOOKS.items()]


@router.post("/incidents", status_code=201, tags=["incidents"])
def open_incident(p: IncidentIn, user: User, lang: Lang):
    with db.connect() as c:
        cur = c.execute("INSERT INTO incidents(user_id,type,platform,notes,created_at) VALUES(?,?,?,?,?)",
                        (user["id"], p.type, p.platform, p.notes, db.now()))
        row = c.execute("SELECT * FROM incidents WHERE id=?", (cur.lastrowid,)).fetchone()
    db.notify(user["id"], "high", "notif.incident_opened", {"title": t("inc.type." + p.type, lang)})
    db.audit(user["id"], "incident.open", p.type)
    risk_engine.snapshot(user["id"])
    return _incident_out(row, lang)


@router.get("/incidents", tags=["incidents"])
def list_incidents(user: User, lang: Lang):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM incidents WHERE user_id=? ORDER BY id DESC LIMIT 100", (user["id"],)).fetchall()
    return [_incident_out(r, lang) for r in rows]


@router.get("/incidents/{inc_id}", tags=["incidents"])
def get_incident(inc_id: int, user: User, lang: Lang):
    return _incident_out(_inc_row(user["id"], inc_id), lang)


@router.post("/incidents/{inc_id}/steps", tags=["incidents"])
def toggle_step(inc_id: int, p: StepIn, user: User, lang: Lang):
    row = _inc_row(user["id"], inc_id)
    if p.step not in incident.PLAYBOOKS[row["type"]]:
        raise ApiError(422, "err.not_found")
    done = [s for s in db.loads(row["done_steps"]) if s != p.step]
    if p.done:
        done.append(p.step)
    with db.connect() as c:
        c.execute("UPDATE incidents SET done_steps=? WHERE id=?", (db.dumps(done), inc_id))
    return _incident_out(_inc_row(user["id"], inc_id), lang)


@router.post("/incidents/{inc_id}/close", tags=["incidents"])
def close_incident(inc_id: int, user: User, lang: Lang):
    _inc_row(user["id"], inc_id)
    with db.connect() as c:
        c.execute("UPDATE incidents SET status='closed', closed_at=? WHERE id=?", (db.now(), inc_id))
    risk_engine.snapshot(user["id"])
    return _incident_out(_inc_row(user["id"], inc_id), lang)


@router.get("/incidents/{inc_id}/report", response_class=HTMLResponse, tags=["incidents"])
def incident_report(inc_id: int, user: User, lang: Lang):
    out = _incident_out(_inc_row(user["id"], inc_id), lang)
    return reports.incident_report(out, out["steps"], lang)


# ===================================================================== awareness
@router.get("/awareness/scenarios", tags=["awareness"])
def scenarios(user: User, lang: Lang):
    """Sample messages only. The answer key is NOT included."""
    return [{"id": k, "channel": v[1], "difficulty": v[3], "text": t(f"aw.{k}.text", lang)}
            for k, v in awareness.SCENARIOS.items()]


@router.post("/awareness/answer", tags=["awareness"])
def answer(p: AnswerIn, user: User, lang: Lang):
    if p.scenario_id not in awareness.SCENARIOS:
        raise ApiError(404, "err.not_found")
    correct = awareness.score_attempt(p.scenario_id, p.decision)
    with db.connect() as c:
        c.execute("INSERT INTO awareness_attempts(user_id,scenario_id,decision,correct,created_at) VALUES(?,?,?,?,?)",
                  (user["id"], p.scenario_id, p.decision, int(correct), db.now()))
    risk_engine.snapshot(user["id"])
    is_phish, _, flags, _ = awareness.SCENARIOS[p.scenario_id]
    return {"correct": correct, "is_phishing": is_phish, "why": t(f"aw.{p.scenario_id}.why", lang),
            "red_flags": [t("aw.flag." + f, lang) for f in flags]}


@router.get("/awareness/summary", tags=["awareness"])
def awareness_summary(user: User, lang: Lang):
    with db.connect() as c:
        rows = c.execute("SELECT scenario_id, correct FROM awareness_attempts WHERE user_id=? ORDER BY id DESC LIMIT 50",
                         (user["id"],)).fetchall()
    score, stats = awareness.awareness_risk([dict(r) for r in rows])
    weak = sorted(stats["weak_flags"].items(), key=lambda kv: kv[1], reverse=True)
    return {"risk": score, "min_attempts": awareness.MIN_ATTEMPTS, "attempts": stats["attempts"],
            "correct": stats["correct"], "fell_for_phishing": stats["fell_for"], "false_alarms": stats["false_alarms"],
            "weak_spots": [{"flag": f, "label": t("aw.flag." + f, lang), "count": n} for f, n in weak]}
