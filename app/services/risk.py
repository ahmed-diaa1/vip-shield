"""Central Risk Scoring Engine: one composite score from every module, with history and priorities.

Composite = 0.7 * weighted_mean(assessed domains) + 0.3 * worst_domain  (+ open-incident bump)
The "worst domain" term encodes the weakest-link principle: one critical hole is not averaged away.
Unassessed domains are excluded and reported through `coverage`, never silently counted as safe.
"""
from app import db
from app.services import account_security, awareness, incident
from app.services.common import Item, clamp, risk_level

WEIGHTS = {"phishing": 0.15, "accounts": 0.25, "device": 0.20, "identity": 0.10,
           "exposure": 0.15, "awareness": 0.10}
INCIDENT_BUMP, INCIDENT_BUMP_MAX = 8, 20
MAX_SNAPSHOTS = 200


def _domain_scores(user_id: int) -> tuple[dict, dict]:
    """Return ({domain: score|None}, {domain: [stored recommendation dicts]})."""
    scores: dict[str, int | None] = {k: None for k in WEIGHTS}
    recs: dict[str, list[dict]] = {k: [] for k in WEIGHTS}

    ph = db.list_assessments(user_id, 5, "phishing")
    if ph:
        scores["phishing"] = clamp(sum(r["score"] for r in ph) / len(ph))
        recs["phishing"] = db.loads(ph[0]["recommendations"])

    with db.connect() as c:
        accts = c.execute("SELECT * FROM accounts WHERE user_id=?", (user_id,)).fetchall()
        ident = c.execute("SELECT COUNT(*) n FROM identities WHERE user_id=?", (user_id,)).fetchone()["n"]
        cases = c.execute("SELECT score FROM impersonation_cases WHERE user_id=? AND status IN ('open','reported')",
                          (user_id,)).fetchall()
        attempts = c.execute("SELECT scenario_id, correct FROM awareness_attempts WHERE user_id=? ORDER BY id DESC LIMIT 20",
                             (user_id,)).fetchall()
    if accts:
        s = [a["score"] for a in accts]
        scores["accounts"] = clamp(0.6 * sum(s) / len(s) + 0.4 * max(s))
        for a in accts:
            _, _, r = account_security.assess_account(db.loads(a["answers"]))
            recs["accounts"] += [{**x.to_stored(), "params": {"account": a["label"]}} for x in r]
    dev = db.list_assessments(user_id, 1, "device")
    if dev:
        scores["device"] = dev[0]["score"]
        recs["device"] = db.loads(dev[0]["recommendations"])
    if ident:
        scores["identity"] = max([c["score"] for c in cases], default=0)
        if cases:
            recs["identity"] = [Item("rec.id.report_platform", impact=30, effort=1, severity="high").to_stored()]
    exp = db.list_assessments(user_id, 5, "email_exposure")
    if exp:
        scores["exposure"] = max(r["score"] for r in exp)
        recs["exposure"] = db.loads(exp[0]["recommendations"])
    a_score, _ = awareness.awareness_risk([dict(a) for a in attempts])
    if a_score is not None:
        scores["awareness"] = a_score
        recs["awareness"] = [Item("rec.aw.keep_training", impact=min(a_score, 40), effort=1).to_stored()]
    return scores, recs


def compute(user_id: int) -> dict:
    scores, recs = _domain_scores(user_id)
    assessed = {k: v for k, v in scores.items() if v is not None}
    coverage = sum(WEIGHTS[k] for k in assessed)
    with db.connect() as c:
        open_inc = c.execute("SELECT type FROM incidents WHERE user_id=? AND status='open'", (user_id,)).fetchall()
    bump = min(INCIDENT_BUMP * len(open_inc), INCIDENT_BUMP_MAX)

    if assessed:
        wmean = sum(WEIGHTS[k] * v for k, v in assessed.items()) / coverage
        composite = clamp(0.7 * wmean + 0.3 * max(assessed.values()) + bump)
    else:
        composite = 0

    domains = [{"key": k, "score": scores[k], "risk": risk_level(scores[k]) if scores[k] is not None else None,
                "weight": WEIGHTS[k], "assessed": scores[k] is not None} for k in WEIGHTS]

    # Priorities: expected composite gain per unit effort.
    priorities: dict[str, dict] = {}
    for k, items in recs.items():
        if scores[k] is None:
            continue
        for r in items:
            gain = r.get("impact", 0) * (WEIGHTS[k] / coverage) * 0.7
            if r.get("severity") == "info" or gain <= 0:
                continue
            p = {**r, "domain": k, "gain": round(gain, 1), "priority": round(gain / max(r.get("effort", 1), 1), 2)}
            key = r["code"] + str(r.get("params", {}).get("account", ""))
            if key not in priorities or p["priority"] > priorities[key]["priority"]:
                priorities[key] = p
    for inc in open_inc:
        priorities["inc-" + inc["type"]] = {"code": "rec.incident.finish", "params": {}, "severity": "high",
                                            "impact": 20, "effort": 1, "domain": "incidents",
                                            "gain": float(INCIDENT_BUMP), "priority": 99.0}
    top = sorted(priorities.values(), key=lambda p: p["priority"], reverse=True)[:8]

    return {"score": composite, "risk": risk_level(composite) if assessed else None,
            "coverage": round(coverage * 100), "low_confidence": coverage < 0.4,
            "domains": domains, "open_incidents": len(open_inc), "priorities": top}


def snapshot(user_id: int) -> dict:
    """Compute the composite and persist it to the history (only when something is assessed)."""
    res = compute(user_id)
    if res["risk"] is None:
        return res
    with db.connect() as c:
        c.execute("INSERT INTO risk_snapshots(user_id,score,domains,created_at) VALUES(?,?,?,?)",
                  (user_id, res["score"], db.dumps({d["key"]: d["score"] for d in res["domains"]}), db.now()))
        c.execute("""DELETE FROM risk_snapshots WHERE user_id=? AND id NOT IN
                     (SELECT id FROM risk_snapshots WHERE user_id=? ORDER BY id DESC LIMIT ?)""",
                  (user_id, user_id, MAX_SNAPSHOTS))
    return res


def history(user_id: int, limit: int = 60) -> list[dict]:
    with db.connect() as c:
        rows = c.execute("SELECT id,score,domains,created_at FROM risk_snapshots WHERE user_id=? ORDER BY id DESC LIMIT ?",
                         (user_id, limit)).fetchall()
    return [{"id": r["id"], "score": r["score"], "domains": db.loads(r["domains"]), "created_at": r["created_at"]}
            for r in reversed(rows)]


def summary(user_id: int) -> dict:
    res = compute(user_id)
    hist = history(user_id)
    res["history"] = [{"score": h["score"], "created_at": h["created_at"]} for h in hist]
    prev = hist[-2] if len(hist) >= 2 else None
    res["trend"] = {"previous": prev["score"] if prev else None,
                    "delta": (res["score"] - prev["score"]) if prev else None}
    if hist:
        first = hist[0]
        res["before_after"] = {"baseline_score": first["score"], "baseline_date": first["created_at"],
                               "current_score": res["score"], "improvement": first["score"] - res["score"],
                               "domains": [{"key": d["key"], "before": first["domains"].get(d["key"]), "after": d["score"]}
                                           for d in res["domains"]]}
    else:
        res["before_after"] = None
    return res
