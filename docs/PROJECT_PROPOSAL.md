# VIP Shield: Project Proposal (v2.0)

**One-line:** a single platform that fuses **AI phishing detection + account/identity protection + mobile-device posture** into one explainable risk score with prioritized, measurable remediation.

## Problem
People face phishing, account takeover, impersonation and leaked credentials, but existing tools are siloed and say "dangerous" without explaining why or what to fix first. Arabic-language scams are poorly served.

## Contribution
1. Bilingual (Arabic/English, incl. dialect) explainable phishing analysis.
2. A **central risk engine** (weakest-link composite, coverage-aware, history + before/after).
3. Tamper-evident impersonation evidence.
4. Incident-response playbooks and an awareness simulator tied back into the score.
5. Privacy by design and ethical-use constraints (no credentials, no crawling).

## Scope decisions (ambition: strong integrated graduation project, with a startup path)
Web application first (PWA installable on Android); native Android scanner specified in `ANDROID_ROADMAP.md`. Core emphasis: AI + cybersecurity + mobile security, joined by one engine.

## Phases
| # | Phase | Status |
|---|---|---|
| 1 | Auth + database + multi-user + admin | ✔ done |
| 2 | Bilingual ML phishing + URL analysis + XAI | ✔ done (synthetic data) |
| 3 | Central risk engine, history, priorities | ✔ done |
| 4 | Account security assessment | ✔ done |
| 5 | Identity monitoring (user-supplied data) | ✔ done |
| 6 | Android security app | specified, collector sketched |
| 7 | Incident response | ✔ done |
| 8 | Awareness simulator | ✔ done |
| 9 | Reports + notifications | ✔ printable HTML/PDF, in-app (push planned) |
| 10 | Cloud deployment + commercial tiers | planned |

## Future commercial tiers (concept only)
Free (basic assessments) · Personal (alerts, reports) · Creator (identity monitoring) · Business (multi-user dashboard). Nothing is sold before the hardening and independent testing in `THREAT_MODEL.md`.

## Limitations (state them in the defense)
Synthetic training data; heuristic identity matching without live platform data; demo breach provider; no native app yet; SQLite single-node.
