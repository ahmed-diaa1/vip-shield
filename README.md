# VIP Shield

Our graduation project: a web app that scores a person's own digital security in one number and says what to fix first.

You sign in, answer a few questions about your accounts and your device, paste the messages you are unsure about, and the app returns a risk score with the weakest items at the top.

## Running it

On Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py -m uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. The API docs are at `/docs`. `start_local.ps1` does the same in one step.

The first start trains or loads the phishing model, which takes a few seconds. The SQLite database and a local JWT key are created on first run. `VIP_DB_PATH` and `VIP_SECRET_KEY` override both. Tests run with `py -m pytest -q` or `run_tests.ps1`.

## What each part does

- Overview: the current score, how it moved, and the ranked list of fixes.
- Phishing: paste a message in Arabic or English and get a verdict with the words that pushed it up or down.
- URL: static checks on a link, without opening it.
- Accounts: a short questionnaire per account (password reuse, MFA, recovery email, sessions) and a score for each one.
- Device: self-reported posture, screen lock, updates, unknown sessions.
- Identity: checks a handle or display name you supply against an account you own, and seals the evidence with a hash.
- Exposure: a demo breach lookup, and a password check that sends only five characters of a SHA-1 hash.
- Incidents: step-by-step playbooks for account takeover, phishing, a lost device and similar, with progress saved.
- Awareness: twelve scenarios, and every answer feeds back into the score.
- Reports: printable HTML for the score and for a single assessment.
- Admin: user feedback review, the user list, and the audit log.

## What is not finished

The phishing model trains on 2,700 synthetic messages written for this project. The numbers in `models/evaluation.json` measure the pipeline, not real-world accuracy. The breach data is a demo set. Identity matching is a heuristic over data the user types in, not a live check against the platforms. The Android app is a roadmap and one reference collector, not an app. Nothing here has had an independent penetration test.

The app asks for nothing secret on purpose: no passwords, no OTPs, no recovery phrases.

## Team

Mohamed Ahmed Gouda, Amir Karim, Ahmed Diaa, Abdullah Mohamed, Mohamed Essam.

Elsewedy University of Technology, Network and Cyber Security.
