"""Incident Response playbooks. Steps are shared, reusable actions identified by i18n code."""

STEPS = {
    "secure_email": "inc.step.secure_email", "change_password": "inc.step.change_password",
    "revoke_sessions": "inc.step.revoke_sessions", "enable_mfa": "inc.step.enable_mfa",
    "review_recovery": "inc.step.review_recovery", "check_forwarding": "inc.step.check_forwarding",
    "notify_contacts": "inc.step.notify_contacts", "scan_device": "inc.step.scan_device",
    "contact_bank": "inc.step.contact_bank", "report_platform": "inc.step.report_platform",
    "preserve_evidence": "inc.step.preserve_evidence", "remote_lock": "inc.step.remote_lock",
    "change_sim_pin": "inc.step.change_sim_pin", "dont_pay": "inc.step.dont_pay",
    "check_other_accounts": "inc.step.check_other_accounts", "document": "inc.step.document",
}

PLAYBOOKS = {
    "account_takeover": ["secure_email", "change_password", "revoke_sessions", "enable_mfa",
                         "review_recovery", "check_forwarding", "check_other_accounts",
                         "notify_contacts", "preserve_evidence", "document"],
    "phishing_clicked": ["scan_device", "change_password", "revoke_sessions", "enable_mfa",
                         "contact_bank", "check_other_accounts", "report_platform", "document"],
    "credentials_leaked": ["change_password", "check_other_accounts", "enable_mfa", "revoke_sessions",
                           "review_recovery", "document"],
    "device_lost": ["remote_lock", "change_sim_pin", "revoke_sessions", "change_password",
                    "contact_bank", "enable_mfa", "document"],
    "impersonation": ["preserve_evidence", "report_platform", "notify_contacts", "dont_pay",
                      "secure_email", "document"],
    "financial_fraud": ["contact_bank", "dont_pay", "preserve_evidence", "change_password",
                        "report_platform", "document"],
}


def playbook(kind: str) -> list[dict]:
    return [{"id": s, "code": STEPS[s]} for s in PLAYBOOKS[kind]]


def progress(kind: str, done: list[str]) -> int:
    steps = PLAYBOOKS[kind]
    return round(100 * len([s for s in steps if s in done]) / len(steps))
