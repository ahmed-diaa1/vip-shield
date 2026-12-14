"""Account Security Intelligence: scores the *settings* of an account from yes/no answers.
No password, OTP or session token is ever requested or stored."""
from app.services.common import Item, clamp

MFA_LEVELS = {"none": 35, "sms": 15, "app": 3, "passkey_or_key": 0}

# field -> (risk points when the *bad* answer is given, code, impact, effort)
BOOL_CHECKS = {
    "unique_password":        (False, 20, "acct.reuse_password", 22, 1),
    "password_manager":       (False, 5,  "acct.no_manager", 8, 2),
    "recovery_email_secured": (False, 10, "acct.recovery_email", 12, 1),
    "recovery_phone_current": (False, 5,  "acct.recovery_phone", 6, 1),
    "login_alerts":           (False, 7,  "acct.login_alerts", 8, 1),
    "sessions_reviewed":      (False, 5,  "acct.sessions", 6, 1),
    "third_party_reviewed":   (False, 5,  "acct.third_party", 6, 2),
    "password_not_shared":    (False, 10, "acct.shared_password", 12, 1),
}


def assess_account(a: dict) -> tuple[int, list[Item], list[Item]]:
    """`a` holds: mfa (none|sms|app|passkey_or_key), unknown_devices(bool), and the BOOL_CHECKS keys."""
    risk = MFA_LEVELS[a["mfa"]]
    findings: list[Item] = []
    recs: list[Item] = []
    if a["mfa"] == "none":
        findings.append(Item("acct.mfa_none", severity="high"))
        recs.append(Item("rec.acct.enable_mfa_app", impact=35, effort=1, severity="high"))
    elif a["mfa"] == "sms":
        findings.append(Item("acct.mfa_sms", severity="medium"))
        recs.append(Item("rec.acct.upgrade_mfa", impact=12, effort=1, severity="medium"))
    else:
        findings.append(Item("acct.mfa_strong", severity="info"))
    for field, (good, pts, code, impact, effort) in BOOL_CHECKS.items():
        if a[field] is good:  # the user answered "no" to a good practice
            risk += pts
            findings.append(Item(code, severity="high" if pts >= 15 else "medium"))
            recs.append(Item("rec." + code, impact=impact, effort=effort,
                             severity="high" if pts >= 15 else "medium"))
    if a["unknown_devices"]:
        risk += 25
        findings.append(Item("acct.unknown_devices", severity="high"))
        recs.insert(0, Item("rec.acct.possible_takeover", impact=40, effort=1, severity="high"))
    return clamp(risk), findings, recs
