# Test Plan

Run everything: `python -m pytest -q`

| Layer | File | What it proves |
|---|---|---|
| Core logic | `tests/test_core.py` (30) | password hashing/policy, JWT tamper, rate limiter, URL signals (and no false alarm on official domains), phishing hybrid on bilingual samples (scams ≥35, legit <35), negation guard, Arabic normalization, account/device scoring extremes, breach provider + k-anonymity range, awareness scoring (false-trust costs 2×), playbook integrity, identity look-alikes, evidence-hash sensitivity, risk-engine maths (weakest link, coverage, incident bump, before/after), i18n completeness (every code used in source exists in both languages) |
| Handlers | `tests/test_handlers.py` (10) | registration/login/lockout, message text never stored, **cross-user isolation** on assessments and incidents, account upsert, composite summary, RTL report without script injection, XSS escaping, identity flow + **tamper detection**, incident flow, awareness flow, admin scope, disabled-user rejection, export without hash, erasure cascade, schema rejection |
| HTTP | `tests/test_api.py` (4) | real FastAPI stack: security headers/CSP, 401 on protected routes, full flow, localized errors |

## Manual / demo checks
1. `python scripts/seed_demo.py`, sign in, confirm the history chart shows improvement (before/after).
2. Arabic ⇄ English switch flips layout direction and all server texts.
3. Phishing: Egyptian-dialect scam → MEDIUM/HIGH with highlighted words; genuine OTP notice → LOW.
4. Identity: look-alike handle → HIGH; tamper with the DB row → *Verify* shows "modified".
5. Mobile width 390 px: no horizontal scroll, drawer navigation works.

## Phase 1 additions (18 automated tests)
`tests/test_evaluation.py`: metric primitives (AP, ROC-AUC, recall@FPR, ECE, Brier, threshold tuning, group bootstrap), PII scrubbing, leakage keys.
`tests/test_feedback.py`: consent required, only scrubbed text stored, duplicate/rate/strict-schema checks, admin-only review, reviewer cannot see the
reporter, only approved rows exported, erasure cascade, source-based split + licence gate + write-once + tamper detection, feedback can never reach the frozen test set.
Manual: open a phishing result → *Report it* → preview shows scrubbed text → send → Admin tab → approve → `py scripts\merge_feedback.py`.

## Known gaps
No load test; no browser-automation suite in the repo; model metrics are synthetic (see `AI_MODEL.md`).
