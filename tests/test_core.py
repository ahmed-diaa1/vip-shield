"""Pure-logic tests (no web framework needed)."""
import re
from pathlib import Path

import pytest

from app import db, security
from app.i18n import M, t
from app.services import account_security, awareness, breach, device, identity, incident, phishing, urlintel
from app.services import risk as risk_engine
from app.services.common import Item, render, risk_level

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ security primitives
def test_password_hash_roundtrip():
    h = security.hash_password("Correct-Horse-9")
    assert security.verify_password("Correct-Horse-9", h)
    assert not security.verify_password("wrong", h)
    assert h != security.hash_password("Correct-Horse-9")  # salted


def test_password_policy():
    assert "auth.pw_short" in security.password_problems("abc1")
    assert "auth.pw_common" in security.password_problems("password123")
    assert "auth.pw_mix" in security.password_problems("onlyletterspassword")
    assert "auth.pw_email" in security.password_problems("mohamed-2024-xyz", "mohamed@example.test")
    assert security.password_problems("Tr1cky-Phrase-77", "a@b.co") == []


def test_token_roundtrip_and_tamper():
    tok = security.create_token(7, "user")
    assert security.decode_token(tok)["sub"] == "7"
    assert security.decode_token(tok[:-3] + "abc") is None
    assert security.decode_token("garbage") is None


def test_rate_limiter():
    rl = security.RateLimiter()
    assert all(rl.allow("b", "c", 3, 60) for _ in range(3))
    assert not rl.allow("b", "c", 3, 60)
    assert rl.allow("b", "other", 3, 60)


# ------------------------------------------------------------------ URL analysis (never fetches)
@pytest.mark.parametrize("url,expected", [
    ("http://paypa1-login.xyz/verify", "url.brand_lookalike"),
    ("https://xn--pypal-4ve.com", "url.punycode"),
    ("http://192.168.1.5/login", "url.ip_host"),
    ("https://bit.ly/abc", "url.shortener"),
    ("https://google.com.evil-site.top/login", "url.brand_lookalike"),
    ("https://user@evil.example.top/", "url.userinfo"),
])
def test_url_signals(url, expected):
    codes = {s.code for s in urlintel.analyze_url(url)["signals"]}
    assert expected in codes


def test_official_domains_are_not_flagged():
    for u in ("https://www.paypal.com/signin", "https://accounts.google.com/", "https://www.amazon.eg/"):
        codes = {s.code for s in urlintel.analyze_url(u)["signals"]}
        assert "url.brand_lookalike" not in codes, u


def test_extract_urls_arabic_context():
    urls = urlintel.extract_urls("اضغط هنا https://bad.example.top/x، ثم www.fawry-refund.online/claim.")
    assert any("bad.example.top" in u for u in urls) and any("fawry-refund" in u for u in urls)


# ------------------------------------------------------------------ phishing hybrid
SCAMS = [
    "URGENT! Your PayPal account is suspended. Verify now http://paypa1-secure-login.xyz/verify",
    "حسابك هيتقفل النهاردة لو متأكدتش من بياناتك دلوقتي http://bit.ly/abc",
    "Please send me the code you received by SMS to cancel the transfer",
    "ابعتلي الكود اللي جالك على الموبايل ضروري",
]
LEGIT = [
    "Hey are we still on for dinner tonight?",
    "Your verification code is 482913. Do not share this code with anyone.",
    "رمز التحقق الخاص بك هو 482913. لا تشاركه مع أي شخص.",
    "Reminder: team meeting at 14:15 in room B2. Agenda attached.",
]


def test_scams_flagged_and_legit_not():
    for s in SCAMS:
        assert phishing.analyze_message(s)["score"] >= 35, s
    for s in LEGIT:
        assert phishing.analyze_message(s)["score"] < 35, s


def test_explanations_present():
    r = phishing.analyze_message(SCAMS[0])
    assert r["indicators"] and r["components"]["url"] >= 60
    r2 = phishing.analyze_message("Please send me the code you received by SMS to cancel the transfer")
    assert any(a["delta"] > 0 for a in r2["attribution"])


def test_negation_guard():
    items, _ = phishing.rule_indicators("Never share your password or this code with anyone.")
    assert items == []


def test_preprocess_arabic_normalization():
    assert phishing.preprocess("إِرْسِلْ الكُودَ") == phishing.preprocess("ارسل الكود")
    assert "urltoken" in phishing.preprocess("click https://x.example/a now")


# ------------------------------------------------------------------ account / device
def _acct(**over):
    base = dict(mfa="app", unknown_devices=False, unique_password=True, password_manager=True,
                recovery_email_secured=True, recovery_phone_current=True, login_alerts=True,
                sessions_reviewed=True, third_party_reviewed=True, password_not_shared=True)
    base.update(over)
    return base


def test_account_scoring_extremes():
    good, _, _ = account_security.assess_account(_acct())
    bad, _, recs = account_security.assess_account(_acct(
        mfa="none", unknown_devices=True, unique_password=False, password_manager=False,
        recovery_email_secured=False, login_alerts=False, password_not_shared=False))
    assert good <= 5 and bad >= 85
    assert recs[0].code == "rec.acct.possible_takeover"


def test_device_scoring():
    base = dict(screen_lock="biometric", os_patch_age_days=10, os_supported=True, encryption=True,
                unknown_sources=False, rooted=False, scanner_enabled=True, backup_enabled=True,
                find_my_device=True, sideloaded_apps=0, risky_permission_apps=0)
    assert device.assess_device(base)[0] == 0
    worst = {**base, "screen_lock": "none", "os_patch_age_days": 400, "rooted": True, "encryption": False,
             "unknown_sources": True, "os_supported": False}
    assert device.assess_device(worst)[0] == 100


# ------------------------------------------------------------------ breach / awareness / incident
def test_breach_demo_provider_and_password_range():
    p = breach.get_provider()
    assert p.lookup("demo.vip@example.test") and not p.lookup("nobody@example.test")
    import hashlib
    sha = hashlib.sha1(b"123456").hexdigest().upper()
    assert sha[5:] in p.password_range(sha[:5])
    score, _, _, classes = breach.assess_exposure(p.lookup("leaked.finance@example.test"))
    assert score >= 70 and "financial" in classes


def test_awareness_risk_penalizes_trusting_scams():
    att = lambda sid, ok: {"scenario_id": sid, "correct": ok}  # noqa: E731
    assert awareness.awareness_risk([att("s01", True)] * 3)[0] is None  # too few attempts
    all_right = [att("s01", True), att("s02", True), att("s03", True), att("s04", True), att("s05", True)]
    fell = [att("s01", False)] * 5      # trusted five scams
    alarm = [att("s02", False)] * 5     # five false alarms
    assert awareness.awareness_risk(all_right)[0] == 0
    assert awareness.awareness_risk(fell)[0] == 100
    assert awareness.awareness_risk(alarm)[0] == 50


def test_playbooks_are_valid():
    for kind, steps in incident.PLAYBOOKS.items():
        assert all(s in incident.STEPS for s in steps) and len(set(steps)) == len(steps), kind
        assert t("inc.type." + kind, "en") != "inc.type." + kind
    assert incident.progress("account_takeover", ["secure_email"]) == 10


# ------------------------------------------------------------------ identity
OFFICIAL = {"display_name": "Mona Adel", "handles": {"instagram": "mona.adel"}, "official_urls": ["https://monaadel.com"]}


def test_identity_lookalike_scores_high_and_same_handle_low():
    sus = {"platform": "instagram", "handle": "m0na.ade1", "display_name": "Mona Adel", "profile_url": "",
           "account_age_days": 5, "uses_my_photo": True}
    score, sig, _ = identity.assess_suspect(OFFICIAL, sus)
    assert score >= 70 and any(s.code == "id.handle_visually_identical" for s in sig)
    same = identity.assess_suspect(OFFICIAL, {"platform": "instagram", "handle": "@Mona.Adel"})[0]
    assert same <= 10


def test_identity_url_lookalike():
    sus = {"platform": "facebook", "handle": "", "profile_url": "https://monaade1.com/me"}
    codes = {s.code for s in identity.assess_suspect(OFFICIAL, sus)[1]}
    assert "id.url_lookalike" in codes


def test_identity_new_signals():
    """Optional user-supplied signals (followers, claims_verified, solicitation) raise score."""
    OFFICIAL = {"display_name": "Mona Adel", "handles": {"instagram": "Mona.Adel"}, "official_urls": ["https://monaadel.com"]}
    base = {"platform": "instagram", "handle": "MonaAdel_Support", "display_name": "Mona Adel Support",
            "account_age_days": 12, "followers": 8, "claims_verified": True, "asks_for_money_or_data": True}
    score, sig, rec = identity.assess_suspect(OFFICIAL, base)
    codes = {s.code for s in sig}
    assert score >= 55
    assert "id.low_followers_new" in codes
    assert "id.claims_verified" in codes
    assert "id.solicits_money_or_data" in codes
    assert any(r.code == "rec.id.human_review" for r in rec)


def test_evidence_hash_is_stable_and_sensitive():
    a = identity.evidence_hash({"x": 1, "y": [1, 2]})
    assert a == identity.evidence_hash({"y": [1, 2], "x": 1})
    assert a != identity.evidence_hash({"x": 2, "y": [1, 2]})


# ------------------------------------------------------------------ risk engine
def _user(env):
    with db.connect() as c:
        cur = c.execute("INSERT INTO users(email,name,pw_hash,created_at) VALUES('a@b.co','A','x',?)", (db.now(),))
        return cur.lastrowid


def test_risk_engine_weakest_link_and_coverage(env):
    uid = _user(env)
    assert risk_engine.compute(uid)["risk"] is None  # nothing assessed is NOT "safe"
    db.save_assessment(uid, "device", "d", 20, "LOW", [], [], {})
    one = risk_engine.compute(uid)
    assert one["coverage"] == 20 and one["low_confidence"] and one["score"] == 20
    s, f, r = account_security.assess_account(_acct(mfa="none", unknown_devices=True, unique_password=False))
    with db.connect() as c:
        c.execute("INSERT INTO accounts(user_id,platform,label,answers,score,updated_at) VALUES(?,?,?,?,?,?)",
                  (uid, "gmail", "g", db.dumps(_acct(mfa="none", unknown_devices=True, unique_password=False)), s, db.now()))
    two = risk_engine.compute(uid)
    weighted = (0.20 * 20 + 0.25 * s) / 0.45
    assert two["score"] == round(0.7 * weighted + 0.3 * s)      # weakest-link term applied
    assert two["score"] > weighted
    assert two["priorities"] and two["priorities"][0]["priority"] >= two["priorities"][-1]["priority"]


def test_open_incident_raises_score_and_closing_removes_it(env):
    uid = _user(env)
    db.save_assessment(uid, "device", "d", 20, "LOW", [], [], {})
    base = risk_engine.compute(uid)["score"]
    with db.connect() as c:
        c.execute("INSERT INTO incidents(user_id,type,created_at) VALUES(?,?,?)", (uid, "account_takeover", db.now()))
    assert risk_engine.compute(uid)["score"] == base + 8
    with db.connect() as c:
        c.execute("UPDATE incidents SET status='closed'")
    assert risk_engine.compute(uid)["score"] == base


def test_history_before_after(env):
    uid = _user(env)
    db.save_assessment(uid, "device", "d", 80, "HIGH", [], [], {})
    risk_engine.snapshot(uid)
    db.save_assessment(uid, "device", "d", 20, "LOW", [], [], {})
    risk_engine.snapshot(uid)
    s = risk_engine.summary(uid)
    assert s["before_after"]["improvement"] == 60 and s["trend"]["delta"] == -60


# ------------------------------------------------------------------ i18n completeness
def test_every_code_used_in_source_exists_in_catalog():
    pat = re.compile(r"[\"']((?:phish|url|acct|dev|id|breach|inc|rec|notif|aw|auth|err|report|domain|level|kind)\.[a-z0-9_.]+)[\"']")
    missing = set()
    for f in list((ROOT / "app").rglob("*.py")):
        if f.name == "i18n.py":
            continue
        for code in pat.findall(f.read_text(encoding="utf-8")):
            if not code.endswith(".") and code not in M:
                missing.add((f.name, code))
    assert not missing, missing


def test_dynamic_codes_exist():
    for k in identity.IMPERSONATION_TOKENS[:0] or []:
        pass
    for kind in ("phishing", "url", "account", "device", "email_exposure", "identity"):
        assert "kind." + kind in M
    for k in risk_engine.WEIGHTS:
        assert "domain." + k in M
    for i in range(1, 13):
        assert f"aw.s{i:02d}.text" in M and f"aw.s{i:02d}.why" in M
    for sid, (_, _, flags, _) in awareness.SCENARIOS.items():
        assert all("aw.flag." + f in M for f in flags)
    for steps in incident.STEPS.values():
        assert steps in M
    for c in ("email", "username", "name", "phone", "password_hash", "password_plaintext", "financial", "national_id"):
        assert "breach.class." + c in M


def test_arabic_and_english_differ_and_params_render():
    assert t("url.shortener", "en", domain="bit.ly") != t("url.shortener", "ar", domain="bit.ly")
    assert "bit.ly" in t("url.shortener", "ar", domain="bit.ly")
    assert render([Item("dev.patch_old", {"days": 200}).to_stored()], "en")[0]["text"].count("200") == 1
    assert risk_level(70) == "HIGH" and risk_level(35) == "MEDIUM" and risk_level(34) == "LOW"

