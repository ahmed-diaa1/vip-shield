"""Persist an assessment, raise notifications and refresh the composite risk history."""
from app import db
from app.services import risk as risk_engine
from app.services.common import Item, clamp, render, risk_level


def dedupe_sort(recs: list[Item]) -> list[Item]:
    seen, out = set(), []
    for r in sorted(recs, key=lambda r: r.impact, reverse=True):
        key = (r.code, tuple(sorted(r.params.items())))
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def record(user, kind: str, subject: str, score: int, findings: list[Item], recs: list[Item],
           details: dict, lang: str, notify_kind_label: str | None = None) -> dict:
    score = clamp(score)
    risk = risk_level(score)
    recs = dedupe_sort(recs)
    stored_f, stored_r = [f.to_stored() for f in findings], [r.to_stored() for r in recs]
    aid = db.save_assessment(user["id"], kind, subject, score, risk, stored_f, stored_r, details)
    if risk == "HIGH":
        db.notify(user["id"], "high", "notif.high_risk", {"kind": notify_kind_label or kind, "score": score})
    before = risk_engine.history(user["id"], 1)
    comp = risk_engine.snapshot(user["id"])
    if before and comp["risk"] and comp["score"] - before[-1]["score"] >= 10:
        db.notify(user["id"], "medium", "notif.score_up", {"delta": comp["score"] - before[-1]["score"]})
    return {"assessment_id": aid, "score": score, "risk": risk,
            "findings": render(stored_f, lang), "recommendations": render(stored_r, lang),
            "composite": {"score": comp["score"], "risk": comp["risk"], "coverage": comp["coverage"]}}
