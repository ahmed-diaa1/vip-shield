# Architecture

VIP Shield is three pieces and one process. A single-page app in the browser, a FastAPI application, and a SQLite file. The SPA is served by the same FastAPI app, so running the server is the whole deployment.

```
Browser SPA (Arabic/English, RTL, PWA)
        |
        | HTTPS + JSON, Bearer JWT
        v
FastAPI app  app/main.py
        |
        +-- routers/  auth · scans · modules · insights · feedback
        +-- deps.py   authentication, current user, admin scope, rate limits
        +-- services/ the actual logic, no HTTP in here
        |
        v
SQLite file (11 tables) + models/phishing_model.joblib
```

## How a request travels

Take one real path, pasting a message on the Phishing screen.

1. The SPA sends `POST /api/scan/phishing` with the text and the bearer token.
2. `deps.py` decodes the token, loads the user, rejects a disabled account, and applies the per-user rate limit. Every protected route depends on it, so a new route cannot forget authentication.
3. `routers/scans.py` validates the body with the Pydantic schema. Message length is capped at 10,000 characters, which is a denial-of-service boundary, not a UI preference.
4. `services/phishing.py` runs the model, the rules and the link analysis, and returns a score plus `Item` objects. An `Item` is a code with numbers attached, never a sentence.
5. The router renders those codes through `i18n.py` in the caller's language and returns JSON.
6. The SPA draws it. All text goes in through `textContent`, never `innerHTML`, so a message pasted from an attacker cannot inject markup.

The same shape holds everywhere: routers validate and render, services compute, `deps.py` enforces access.

## Codes, not strings

Services emit stable codes like `url.no_https` and `rec.pw.reuse`. The message catalogue in `app/i18n.py` holds the English and Arabic text for each one. Two things follow from that.

History stays translatable. A recommendation stored last month re-renders in whichever language the user is reading today, because what was stored is the code and its parameters, not an English sentence.

A test walks the source for every code used and fails if one is missing from either language. `tests/test_core.py` includes it.

## The risk engine

`app/services/risk.py` is the only place that combines modules.

```
composite = 0.7 * weighted_mean(assessed domains) + 0.3 * worst(assessed domains)
            + 8 * open_incidents   (capped at 20)
```

Weights: accounts 0.25, device 0.20, phishing 0.15, exposure 0.15, identity 0.10, awareness 0.10.

Domains that have not been assessed are `None` and drop out of both terms. They are counted into `coverage` instead, so the overview can say "85% of areas assessed" rather than quietly scoring an empty profile as safe. A domain scored 0 because nothing was entered would read as perfect security, which is the opposite of what it means.

Two of the domains are themselves blends, on purpose. Accounts is `0.6 * mean + 0.4 * max` over the user's accounts, and identity takes the worst open impersonation case. In both, one bad item is the thing that gets you owned, and an average would bury it.

Each recommendation carries `impact` (0 to 100) and `effort` (1 to 3). Ranking is `impact / effort`, so cheap fixes come first. The alternative, sorting by impact alone, always puts "use a password manager everywhere" at the top, which is the one item nobody does.

Every assessment also appends a row to `risk_snapshots`. That single table gives the trend line, the before/after figure and the printable report.

## Data model

| Table | Holds |
|---|---|
| `users` | email, name, scrypt password hash, role, language, enabled flag |
| `assessments` | one row per module run: score, stored recommendations, parameters |
| `accounts` | one row per account the user assesses, upserted by platform and label |
| `identities` | the user's own official handles and links, used as the reference |
| `impersonation_cases` | a suspect profile, the similarity signals, the evidence hash, status |
| `incidents` | type, playbook state, which steps are done, close time |
| `awareness_attempts` | one row per scenario answered, and whether it was right |
| `risk_snapshots` | composite score and per-domain scores over time |
| `notifications` | in-app notices, read flag |
| `feedback_reports` | scrubbed text a user says was misjudged, the model verdict, the review state |
| `audit_log` | who did what, for the admin screen |

SQLite with foreign keys enforced per connection. Values always go in as bound parameters; the only SQL built by interpolation is a table name taken from a fixed list in the export path. The database file is created on first run at `VIP_DB_PATH`, or `./vip_shield.db`.

## Privacy rules that live in code, not in a policy page

Message text is never stored. `assessments` keeps the digest of the text, the score and the derived numbers. There is a test that posts a message and then asserts the text appears in no table.

Emails in breach results are stored masked. Administrators see aggregate counts, the audit log and the feedback queue, not other people's assessment content; `tests/test_handlers.py` covers that isolation in both directions.

Export returns the user's own data without the password hash. Erasure deletes across all eleven tables in one transaction, so no orphan rows survive.

The password check is k-anonymity: the browser hashes the password with SHA-1 through `crypto.subtle` and sends the first five hex characters. The full password never leaves the page, and the local list is small enough that the endpoint is a demo rather than a real check.

## Pluggable providers

`services/breach.py` defines a `BreachProvider` protocol with `lookup(email)` and `password_range(prefix)`. The bundled `DemoProvider` reads a synthetic dataset. Swapping in a licensed API means implementing two methods and changing `get_provider()`; nothing above it knows the difference.

The phishing model follows the same idea through a function argument: `analyze_message(text, ml_fn=...)` lets the evaluation harness score a retrained or external model through the identical blend, so the numbers in `models/evaluation.json` describe the pipeline the app actually uses.

## What this architecture does not have

One process, one file, no queue. The rate limiter is in memory, so it resets on restart and does not survive a second worker. Horizontal scaling would need the limiter moved out and SQLite replaced. For a graduation project that runs on one laptop, that trade kept the code readable, and it is written down here rather than discovered later.

There is no background worker. The phishing model trains at startup if the joblib file is missing, which blocks the first request for a few seconds.

The Android agent does not exist. The API already accepts a device payload marked `source: android_agent`, and `mobile/android_reference/DevicePostureCollector.kt` is an uncompiled sketch of what such a collector would read.
