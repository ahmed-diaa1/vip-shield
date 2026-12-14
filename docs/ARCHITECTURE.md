# Architecture (v2.0)

```
 Browser SPA (Arabic/English, RTL, PWA)  ──HTTPS/JSON + Bearer JWT──►  FastAPI app
                                                                       │
   routers/  auth · scans · modules (identity, incidents, awareness) · insights (risk, reports, admin)
                                                                       │
   services/ phishing (ML + rules + XAI) · urlintel · account_security · device · identity · breach
             incident · awareness · risk (central engine) · records · reports
                                                                       │
   SQLite (users, assessments, accounts, identities, cases, incidents, attempts, snapshots, notifications, audit)
```

## Principles
* **Codes, not strings.** Services emit i18n codes (`url.punycode`); the API renders them in the caller's language, so stored history re-renders in either language.
* **One risk language.** Every module returns a 0-100 *risk* score (higher = worse) and LOW/MEDIUM/HIGH bands (<35, <70, ≥70).
* **Central engine.** `services/risk.py` combines domains: `0.7 × weighted mean + 0.3 × worst domain (+8 per open incident, max 20)`. Unassessed domains are excluded and shown as *coverage* instead of being counted as safe. Weights: accounts .25, device .20, phishing .15, exposure .15, identity .10, awareness .10.
* **Priorities.** Each recommendation carries `impact` (0-100) and `effort` (1-3); ranking = expected composite gain ÷ effort.
* **History.** Every assessment appends a snapshot, giving the trend, risk history and before/after views.
* **Privacy by design.** Message text is never stored (digest + derived numbers only); email is stored masked; administrators see aggregate counts only; users can export and erase their data.
* **Pluggable providers.** `BreachProvider` interface: ships with a synthetic demo provider; a licensed API plugs in without touching the rest.

## Module map
| Module | Input | Output |
|---|---|---|
| Phishing | text (AR/EN) | score, verdict, indicators, per-link analysis, word attribution |
| Links | URL text (never fetched) | lexical risk signals |
| Accounts | settings questionnaire (no secrets) | per-account security score + ranked fixes |
| Device | manual checklist / Android agent | posture score + fixes |
| Identity | owner's official handles/links + suspect details | similarity signals, SHA-256 sealed evidence, verify endpoint |
| Exposure | email (demo provider), password prefix (k-anonymity) | breached data classes + response steps |
| Incidents | incident type | ordered playbook, progress, printable report |
| Awareness | answers to sample messages | accuracy, false-trust vs false-alarm, weak spots |
