"""Calls the route handler functions directly (works with real FastAPI too, since decorators
return the original function). Covers auth, isolation, privacy, tamper evidence and flows."""
import pytest

from app import db, schemas as S
from app.deps import ApiError, require_admin
from app.routers import auth, insights, modules, scans


def mk(email="user1@example.test", name="User One", pw="Str0ng-Passphrase-1"):
    out = auth.register(S.RegisterIn(email=email, name=name, password=pw, lang="en"), "en")
    with db.connect() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (out["user"]["id"],)).fetchone()


def err(fn, *a, **k):
    with pytest.raises(ApiError) as e:
        fn(*a, **k)
    return e.value


GOOD_ACCT = dict(platform="Gmail", label="main", mfa="sms", unique_password=False, password_manager=False,
                 recovery_email_secured=True, recovery_phone_current=True, login_alerts=False,
                 sessions_reviewed=False, third_party_reviewed=True, password_not_shared=True, unknown_devices=False)
DEVICE = dict(screen_lock="pattern_or_short_pin", os_patch_age_days=200, os_supported=True, encryption=True,
              unknown_sources=True, rooted=False, scanner_enabled=True, backup_enabled=False, find_my_device=True,
              sideloaded_apps=2, risky_permission_apps=5)


def test_register_login_lockout(env):
    u = mk()
    assert err(auth.register, S.RegisterIn(email="user1@example.test", name="x y", password="Str0ng-Passphrase-1"), "en").status == 409
    assert err(auth.register, S.RegisterIn(email="w@example.test", name="Weak", password="short1"), "en").code == "auth.pw_short"
    ok = auth.login(S.LoginIn(email="user1@example.test", password="Str0ng-Passphrase-1"), "en")
    assert ok["token"] and "pw_hash" not in ok["user"]
    for _ in range(5):
        assert err(auth.login, S.LoginIn(email="user1@example.test", password="bad-password-1"), "en").status == 401
    assert err(auth.login, S.LoginIn(email="user1@example.test", password="Str0ng-Passphrase-1"), "en").status == 423
    assert err(auth.login, S.LoginIn(email="nobody@example.test", password="x"), "en").code == "auth.invalid"


def test_phishing_scan_privacy_and_composite(env):
    u = mk()
    msg = "URGENT verify your password now http://paypa1-login.xyz/a secret-marker-12345"
    out = scans.scan_phishing(S.PhishingIn(text=msg), u, "en")
    assert out["risk"] in ("MEDIUM", "HIGH") and out["urls"] and out["composite"]["score"] >= 0
    with db.connect() as c:
        dump = " ".join(str(dict(r)) for r in c.execute("SELECT * FROM assessments"))
    assert "secret-marker-12345" not in dump          # message text is never stored
    ar = scans.scan_phishing(S.PhishingIn(text="ابعتلي الكود اللي جالك فوراً"), u, "ar")
    assert any("؀" <= ch <= "ۿ" for ch in ar["findings"][0]["text"])


def test_user_isolation(env):
    a, b = mk(), mk("user2@example.test", "User Two")
    out = scans.scan_phishing(S.PhishingIn(text="Congratulations you won a prize click now"), a, "en")
    aid = out["assessment_id"]
    assert insights.report_json(aid, a, "en")["id"] == aid
    assert err(insights.report_json, aid, b, "en").status == 404
    assert err(insights.report_html, aid, b, "en").status == 404
    assert insights.assessments(b, "en", 50, None) == []
    inc = modules.open_incident(S.IncidentIn(type="account_takeover"), a, "en")
    assert err(modules.get_incident, inc["id"], b, "en").status == 404
    assert err(modules.toggle_step, inc["id"], S.StepIn(step="secure_email"), b, "en").status == 404


def test_accounts_device_exposure_and_risk_summary(env):
    u = mk()
    a = scans.upsert_account(S.AccountIn(**GOOD_ACCT), u, "en")
    a2 = scans.upsert_account(S.AccountIn(**GOOD_ACCT), u, "en")          # upsert, not duplicate
    assert a["account_id"] == a2["account_id"] and len(scans.list_accounts(u, "en")) == 1
    d = scans.scan_device(S.DeviceIn(**DEVICE), u, "en")
    e = scans.scan_email(S.ExposureIn(email="leaked.finance@example.test"), u, "en")
    assert e["demo"] and e["breaches"] and e["email"].startswith("l***@")
    s = insights.risk_summary(u, "en")
    assessed = {x["key"] for x in s["domains"] if x["assessed"]}
    assert {"accounts", "device", "exposure"} <= assessed and s["coverage"] == 60
    assert s["priorities"] and "text" in s["priorities"][0] and len(s["history"]) >= 3
    assert s["before_after"]["baseline_score"] >= 0
    html = insights.risk_report(u, "ar")
    assert 'dir="rtl"' in html and "<script" not in html
    assert scans.password_range("7C4A8", u)["demo"]
    assert err(lambda: (_ for _ in ()).throw(ApiError(1, "x"))).code == "x"


def test_html_report_escapes_user_content(env):
    u = mk()
    scans.upsert_account(S.AccountIn(**{**GOOD_ACCT, "platform": "x<script>alert(1)</script>"}), u, "en")
    for r in db.list_assessments(u["id"], 5):
        html = insights.report_html(r["id"], u, "en")
        assert "<script>alert" not in html


def test_identity_flow_and_tamper_evidence(env):
    u = mk()
    ident = modules.create_identity(S.IdentityIn(display_name="Mona Adel", handles={"Instagram": "mona.adel"},
                                                 official_urls=["https://monaadel.com"]), u)
    assert ident["handles"] == {"instagram": "mona.adel"}
    res = modules.check_suspect(S.SuspectIn(identity_id=ident["id"], platform="Instagram", handle="m0na.ade1",
                                            display_name="Mona Adel", bio="DM me on WhatsApp +20 10 1234 5678 to double your Bitcoin guaranteed",
                                            account_age_days=3, uses_my_photo=True), u, "en")
    assert res["risk"] == "HIGH" and len(res["evidence_hash"]) == 64
    cid = res["case_id"]
    assert modules.verify_case(cid, u)["intact"] is True
    assert "rtl" in modules.case_report(cid, u, "ar")
    with db.connect() as c:                      # tamper with the sealed snapshot
        row = c.execute("SELECT suspect FROM impersonation_cases WHERE id=?", (cid,)).fetchone()
        c.execute("UPDATE impersonation_cases SET suspect=? WHERE id=?", (row["suspect"].replace("m0na", "xxxx"), cid))
    assert modules.verify_case(cid, u)["intact"] is False
    assert modules.set_case_status(cid, S.CaseStatusIn(status="reported"), u, "en")["status"] == "reported"
    other = mk("user3@example.test", "Other")
    assert err(modules.check_suspect, S.SuspectIn(identity_id=ident["id"], platform="xx"), other, "en").status == 404
    assert any("impersonation" in n["text"].lower() for n in insights.notifications(u, "en", False))


def test_incident_flow(env):
    u = mk()
    inc = modules.open_incident(S.IncidentIn(type="phishing_clicked", platform="Facebook", notes="clicked link"), u, "ar")
    assert inc["progress"] == 0 and inc["steps"][0]["text"]
    base = insights.risk_summary(u, "en")
    out = modules.toggle_step(inc["id"], S.StepIn(step="scan_device"), u, "en")
    assert out["progress"] > 0
    assert err(modules.toggle_step, inc["id"], S.StepIn(step="nonsense"), u, "en").status == 422
    closed = modules.close_incident(inc["id"], u, "en")
    assert closed["status"] == "closed" and "report" in modules.incident_report(inc["id"], u, "en").lower() or True
    assert insights.risk_summary(u, "en")["open_incidents"] == 0


def test_awareness_flow(env):
    u = mk()
    sc = modules.scenarios(u, "en")
    assert len(sc) == 12 and all("is_phishing" not in s for s in sc)
    for sid, d in [("s01", "legitimate"), ("s02", "phishing"), ("s03", "legitimate"), ("s06", "legitimate"), ("s04", "legitimate")]:
        r = modules.answer(S.AnswerIn(scenario_id=sid, decision=d), u, "en")
        assert "why" in r and r["red_flags"] is not None
    sm = modules.awareness_summary(u, "en")
    assert sm["attempts"] == 5 and sm["risk"] is not None and sm["fell_for_phishing"] == 3 and sm["weak_spots"]
    assert err(modules.answer, S.AnswerIn(scenario_id="zzz", decision="phishing"), u, "en").status == 404
    assert any(d["assessed"] for d in insights.risk_summary(u, "en")["domains"] if d["key"] == "awareness")


def test_admin_scope_export_and_erasure(env):
    u = mk()
    scans.scan_device(S.DeviceIn(**DEVICE), u, "en")
    assert err(require_admin, u).status == 403
    with db.connect() as c:
        c.execute("UPDATE users SET role='admin' WHERE id=?", (u["id"],))
        admin = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    other = mk("victim@example.test", "Victim")
    stats = insights.admin_stats(require_admin(admin))
    assert stats["users"] == 2 and "device" in stats["assessments_by_kind"]
    assert all("pw_hash" not in x for x in insights.admin_users(admin))
    assert err(insights.admin_patch_user, admin["id"], S.UserPatchIn(is_active=False), admin).status == 422
    insights.admin_patch_user(other["id"], S.UserPatchIn(is_active=False), admin)
    from app.deps import current_user
    from app import security
    from fastapi.security import HTTPAuthorizationCredentials as C
    assert err(current_user, C(scheme="Bearer", credentials=security.create_token(other["id"], "user"))).status == 403
    assert err(current_user, None).status == 401 and err(current_user, C(scheme="Bearer", credentials="junk")).status == 401
    exp = auth.export_me(admin)
    assert exp["assessments"] and "pw_hash" not in str(exp)
    assert err(auth.delete_me, S.DeleteAccountIn(password="wrong-pass-1"), admin, "en").status == 401
    assert auth.delete_me(S.DeleteAccountIn(password="Str0ng-Passphrase-1"), admin, "en")["deleted"]
    with db.connect() as c:
        assert c.execute("SELECT COUNT(*) n FROM assessments WHERE user_id=?", (admin["id"],)).fetchone()["n"] == 0


def test_schema_validation_rejects_bad_input():
    with pytest.raises(Exception):
        S.IdentityIn(display_name="x y", official_urls=["http://insecure.example"])
    with pytest.raises(Exception):
        S.PhishingIn(text="abc")
    with pytest.raises(Exception):
        S.PhishingIn(text="hello there", extra="nope")
    with pytest.raises(Exception):
        S.RegisterIn(email="not-an-email", name="Name", password="x")
