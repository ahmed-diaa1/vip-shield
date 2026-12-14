"""Fill a demo account with realistic SYNTHETIC data for the thesis defense.
   python scripts/seed_demo.py     ->  demo@vipshield.test / Demo-Passw0rd-2026"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import db, schemas as S, security  # noqa: E402
from app.routers import modules, scans  # noqa: E402

db.init_db()
EMAIL, PW = "demo@vipshield.test", "Demo-Passw0rd-2026"
with db.connect() as c:
    if c.execute("SELECT 1 FROM users WHERE email=?", (EMAIL,)).fetchone():
        raise SystemExit("Demo user already exists (delete vip_shield.db to reseed).")
    c.execute("INSERT INTO users(email,name,pw_hash,lang,created_at) VALUES(?,?,?,?,?)",
              (EMAIL, "Demo User", security.hash_password(PW), "ar", db.now()))
    user = c.execute("SELECT * FROM users WHERE email=?", (EMAIL,)).fetchone()

bad = dict(mfa="none", unique_password=False, password_manager=False, recovery_email_secured=False, recovery_phone_current=True,
           login_alerts=False, sessions_reviewed=False, third_party_reviewed=False, password_not_shared=True, unknown_devices=False)
good = dict(bad, mfa="app", unique_password=True, password_manager=True, recovery_email_secured=True, login_alerts=True,
            sessions_reviewed=True, third_party_reviewed=True)
dev = dict(screen_lock="pattern_or_short_pin", os_patch_age_days=200, os_supported=True, encryption=True, unknown_sources=True,
           rooted=False, scanner_enabled=False, backup_enabled=False, find_my_device=True, sideloaded_apps=2, risky_permission_apps=5)
# "Before": weak posture. The later "after" assessments produce a visible improvement in the history chart.
scans.upsert_account(S.AccountIn(platform="Gmail", label="Personal", **bad), user, "en")
scans.upsert_account(S.AccountIn(platform="Instagram", label="Creator", **bad), user, "en")
scans.scan_device(S.DeviceIn(**dev), user, "en")
for text in ["URGENT! Your account is suspended. Verify now http://secure-login-verify.xyz/a",
             "حسابك هيتقفل النهاردة لو متأكدتش من بياناتك http://bit.ly/3xYz12", "Reminder: team meeting at 14:15 in room B2."]:
    scans.scan_phishing(S.PhishingIn(text=text), user, "en")
scans.scan_email(S.ExposureIn(email="demo.vip@example.test"), user, "en")
ident = modules.create_identity(S.IdentityIn(display_name="Demo Creator", handles={"instagram": "demo.creator"},
                                             official_urls=["https://democreator.example.com"]), user)
modules.check_suspect(S.SuspectIn(identity_id=ident["id"], platform="instagram", handle="dem0.creator", display_name="Demo Creator",
                                  account_age_days=6, uses_my_photo=True), user, "en")
inc = modules.open_incident(S.IncidentIn(type="account_takeover", platform="Instagram"), user, "en")
for step in ("secure_email", "change_password", "revoke_sessions", "enable_mfa"):
    modules.toggle_step(inc["id"], S.StepIn(step=step), user, "en")
# "After": hardened account + fixed device
scans.upsert_account(S.AccountIn(platform="Gmail", label="Personal", **good), user, "en")
scans.upsert_account(S.AccountIn(platform="Instagram", label="Creator", **good), user, "en")
scans.scan_device(S.DeviceIn(**dict(dev, screen_lock="biometric", os_patch_age_days=12, unknown_sources=False,
                                    scanner_enabled=True, backup_enabled=True, sideloaded_apps=0, risky_permission_apps=0)), user, "en")
modules.close_incident(inc["id"], user, "en")
print(f"Seeded. Sign in with {EMAIL} / {PW}")
