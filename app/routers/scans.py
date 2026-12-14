import hashlib

from fastapi import APIRouter

from app import config, db
from app.deps import Lang, User, limited
from app.schemas import AccountIn, DeviceIn, ExposureIn, PhishingIn, UrlIn
from app.services import account_security, breach, device, phishing, urlintel
from app.services.common import Item, clamp, render, risk_level
from app.services.records import record

router = APIRouter(prefix="/api", tags=["scans"], dependencies=[limited("scan", config.RATE_SCAN)])


def mask_email(e: str) -> str:
    local, domain = e.split("@", 1)
    return f"{local[:1]}***@{domain}"


@router.post("/scan/phishing")
def scan_phishing(p: PhishingIn, user: User, lang: Lang):
    res = phishing.analyze_message(p.text)
    recs = [Item("rec.phish.dont_click", impact=10, effort=1), Item("rec.phish.report", impact=3, effort=1)]
    if res["score"] >= 35:
        recs += [Item("rec.phish.verify_sender", impact=15, effort=1, severity="medium"),
                 Item("rec.phish.never_share", impact=20, effort=1, severity="high"),
                 Item("rec.phish.if_clicked", impact=12, effort=1)]
    if res["urls"]:
        recs.append(Item("rec.phish.check_domain", impact=12, effort=1))
    # Privacy: the message text itself is NOT stored; only a digest, size and derived numbers.
    digest = hashlib.sha256(p.text.encode()).hexdigest()[:12]
    out = record(user, "phishing", f"message {digest} ({len(p.text)} chars)", res["score"],
                 res["indicators"], recs,
                 {"components": res["components"], "hosts": [u["host"] for u in res["urls"]]},
                 lang, notify_kind_label="phishing")
    out.update({
        "verdict": render([Item(res["verdict"]).to_stored()], lang)[0]["text"],
        "components": res["components"],
        "urls": [{"url": u["url"], "host": u["host"], "risk": u["risk"],
                  "signals": render([s.to_stored() for s in u["signals"]], lang)} for u in res["urls"]],
        "attribution": res["attribution"],
        "method": "ML (TF-IDF + Logistic Regression) + bilingual rules + static URL analysis",
        "limitations": ("Prototype model trained on synthetic data; false positives/negatives are expected. "
                        "Links are never opened. The message text is not stored."),
    })
    return out


@router.post("/scan/url")
def scan_url(p: UrlIn, user: User, lang: Lang):
    res = urlintel.analyze_url(p.url)
    sig = res["signals"]
    recs = [Item("rec.phish.check_domain", impact=12, effort=1)]
    out = record(user, "url", res["host"] or p.url[:60], res["risk"], sig, recs,
                 {"host": res["host"]}, lang, notify_kind_label="url")
    out.update({"host": res["host"], "limitations": "Static analysis only; the link was not visited."})
    return out


@router.post("/scan/email-exposure")
def scan_email(p: ExposureIn, user: User, lang: Lang):
    provider = breach.get_provider()
    records = provider.lookup(p.email)
    score, findings, recs, classes = breach.assess_exposure(records)
    out = record(user, "email_exposure", mask_email(p.email), score, findings, recs,
                 {"provider": provider.name, "classes": classes}, lang, notify_kind_label="email_exposure")
    if records:
        db.notify(user["id"], "medium", "notif.breach_found", {"count": len(records)})
    from app.i18n import t
    out.update({
        "email": mask_email(p.email), "provider": provider.name, "demo": provider.is_demo,
        "breaches": [{"name": r.name, "date": r.date,
                      "data": [t("breach.class." + c, lang) for c in r.data_classes]} for r in records],
        "limitations": ("Synthetic demonstration data only: no real breach database is queried, and "
                        "'no match' never proves an address was not exposed."),
    })
    return out


@router.get("/breach/password-range/{prefix}")
def password_range(prefix: str, user: User):
    """k-anonymity: the browser sends only the first 5 hex chars of SHA-1(password)."""
    from fastapi import HTTPException
    if len(prefix) != 5 or any(ch not in "0123456789abcdefABCDEF" for ch in prefix):
        raise HTTPException(422, "prefix must be 5 hex characters")
    return {"prefix": prefix.upper(), "suffixes": breach.get_provider().password_range(prefix), "demo": True}


@router.post("/scan/device")
def scan_device(p: DeviceIn, user: User, lang: Lang):
    score, findings, recs = device.assess_device(p.model_dump())
    out = record(user, "device", f"device ({p.source})", score, findings, recs,
                 {"source": p.source}, lang, notify_kind_label="device")
    out["limitations"] = ("Posture is based on the values supplied (manual checklist or the official-API Android agent); "
                          "this is not a malware scan.")
    return out


@router.post("/accounts")
def upsert_account(p: AccountIn, user: User, lang: Lang):
    label = p.label or p.platform
    answers = p.model_dump(exclude={"platform", "label"})
    score, findings, recs = account_security.assess_account(answers)
    with db.connect() as c:
        existing = c.execute("SELECT id FROM accounts WHERE user_id=? AND platform=? AND label=?",
                             (user["id"], p.platform.lower(), label)).fetchone()
        if existing:
            c.execute("UPDATE accounts SET answers=?, score=?, updated_at=? WHERE id=?",
                      (db.dumps(answers), score, db.now(), existing["id"]))
            acct_id = existing["id"]
        else:
            cur = c.execute("INSERT INTO accounts(user_id,platform,label,answers,score,updated_at) VALUES(?,?,?,?,?,?)",
                            (user["id"], p.platform.lower(), label, db.dumps(answers), score, db.now()))
            acct_id = cur.lastrowid
    out = record(user, "account", f"{p.platform}: {label}", score, findings, recs,
                 {"account_id": acct_id}, lang, notify_kind_label="account")
    out.update({"account_id": acct_id, "security_score": 100 - score})
    return out


@router.get("/accounts")
def list_accounts(user: User, lang: Lang):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM accounts WHERE user_id=? ORDER BY score DESC", (user["id"],)).fetchall()
    out = []
    for r in rows:
        s, f, rec = account_security.assess_account(db.loads(r["answers"]))
        out.append({"id": r["id"], "platform": r["platform"], "label": r["label"], "score": s,
                    "security_score": 100 - s, "risk": risk_level(s), "updated_at": r["updated_at"],
                    "findings": render([x.to_stored() for x in f if x.severity != "info"], lang),
                    "answers": db.loads(r["answers"])})
    return out


@router.delete("/accounts/{account_id}")
def delete_account(account_id: int, user: User):
    from app.deps import ApiError
    with db.connect() as c:
        cur = c.execute("DELETE FROM accounts WHERE id=? AND user_id=?", (account_id, user["id"]))
        if cur.rowcount == 0:
            raise ApiError(404, "err.not_found")
    return {"deleted": True}
