# VIP Shield

Security advice usually arrives as a list of things you are already not doing. It is written for everyone, so it never says which item on that list matters for the accounts and the phone you actually own. We built VIP Shield for our graduation project to answer a smaller question: for one person, what is the weakest thing right now, and what should be fixed first?

You sign in, answer a short questionnaire about each account and about your phone, and paste in the messages you are unsure about. The app turns that into a risk score from 0 to 100 and a ranked list of fixes, cheapest first. It never asks for a password, a one-time code or a recovery phrase, and it does not keep the text of a message you paste in.

![The overview screen after the demo seed script has run](docs/screenshots/overview.png)

That is the seeded demo account. The score is 53 out of 100, and the two actions worth doing first sit right under it. The bars on the right show which area is pulling the score up. Identity impersonation is at 100 because the demo data includes an open case.

## Messages and links

Paste a message in Arabic or English and the app returns a verdict, a score, the reasons behind it and what to do about it. The link box on the right takes a URL as plain text and never opens it, so you can check a link you would not click yourself.

![A message analysed on the left, the same link checked on the right](docs/screenshots/phishing.png)

This one lands at 75. The model was close to certain, the rules caught the deadline and the request for a code, and the link added its own points on top. The three components are printed under "Why this result", followed by every link found in the text and the signals each one triggered.

## Accounts and incidents

Each account gets its own questionnaire and its own score. The composite score leans on the worst account more than on the average, because one reused password on a mailbox nobody watches is how most account takeovers start.

![Two assessed accounts next to the questionnaire](docs/screenshots/accounts.png)

Once something has happened, the incident module hands you a playbook in the order the steps should be followed and remembers how far you got. The steps are specific: change the password from the service's own site by typing the address yourself, check mail rules and forwarding for anything you did not add, warn your contacts that messages from you may be fake.

![An account takeover playbook with the first steps ticked off](docs/screenshots/incidents.png)

Device posture is a checklist too, with the questions a phone actually raises: how old the last security patch is, whether the bootloader is unlocked, whether anything was installed from outside the store.

![The device checklist](docs/screenshots/device.png)

## How the score is put together

Every module returns a risk number from 0 to 100, where higher is worse, plus recommendations that each carry an estimated impact and an estimated effort. The composite is

```
0.7 * weighted mean of the assessed areas + 0.3 * the worst assessed area
```

plus 8 points for every open incident, capped at 20. The weights are accounts 0.25, device 0.20, phishing 0.15, exposure 0.15, identity 0.10 and awareness 0.10.

The mix is on purpose. A plain average hides one catastrophic hole behind five tidy areas. Taking only the worst area punishes a single bad score and ignores everything else. The weighted mean keeps the whole picture, the worst-area term makes the weakest link count, and the incident bump covers the case where something has already gone wrong.

Areas you have not assessed are left out of the average and reported as coverage instead. Counting them as safe would quietly reward someone who has answered nothing.

Recommendations are ranked by expected gain divided by effort, so a two-minute fix that closes a large hole comes before a tedious one that closes a small one.

## How the phishing check works

Three components vote, and their votes are blended into one score.

The first is a model: word and character n-gram TF-IDF into a logistic regression, trained on 2,700 synthetic messages written for this project. Character n-grams earn their place because attackers misspell brand names on purpose, and because Arabic text in the wild arrives with and without diacritics.

The second is a set of hand-written rules, bilingual, looking for what a model trained on 2,700 examples cannot be trusted to learn: a deadline, a request for a code or a password, a link whose visible text differs from where it goes, a domain on a cheap TLD, a brand name one character off.

The third is the links. Each one is parsed and scored on its own features, the scheme, punycode and homoglyphs, the edit distance to a list of brand names, the number of subdomains, redirect parameters in the query string. The page is never fetched. That is deliberate: fetching a live phishing link from the app would leak the user's IP to the attacker and turn the analysis into a click.

The blend is `0.7 * model + 0.3 * rules`. If the message contains links, the result becomes `0.75 * that + 0.25 * worst link`, and a link scoring 60 or above forces the final score to at least 70, because one clearly hostile link is enough on its own.

The "why" section comes from occlusion: the app removes each word in turn, asks the model again, and reports the words whose removal drops the score the most. It costs a few hundred model calls per message, which is why the bulk evaluation path switches it off.

## Running it

On Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py -m uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000. The API documentation is at `/docs`. `start_local.ps1` does the same in one step.

The first start trains the phishing model or loads it from `models/`, which takes a few seconds. The SQLite database and a local JWT key are created on first run; `VIP_DB_PATH` and `VIP_SECRET_KEY` override where they go.

For a filled account to look at, run `py scripts/seed_demo.py` once. It creates `demo@vipshield.test` with the password `Demo-Passw0rd-2026`, adds two accounts, a device assessment, an open impersonation case and enough history to draw the trend line. Delete `vip_shield.db` to start over.

Tests run with `py -m pytest -q`, or `run_tests.ps1`. Sixty-three of them, covering the risk engine, every module endpoint, the phishing pipeline, the feedback flow and the evaluation harness.

## What each part does

| Screen | What it takes | What it gives back |
|---|---|---|
| Overview | everything else | the composite score, the trend, the ranked fixes |
| Phishing & Links | a message, a URL as text | verdict, score, indicators, per-link signals, word attribution |
| Accounts | a questionnaire per account, no secrets | a score per account and the fixes that move it |
| Device | a checklist | posture score and fixes |
| Identity | your official handles and links, then a suspect profile | similarity signals and a sealed evidence hash |
| Breach exposure | an email against a demo dataset, a password as a SHA-1 prefix | exposed data classes, and a common-password check |
| Incidents | the type of incident | an ordered playbook with saved progress and a printable report |
| Awareness | twelve sample messages | accuracy, false alarms, and the weak spots feeding the score |
| Reports | any assessment | printable HTML for the whole score or one assessment |

Administrators get one extra screen: model-error reports from users, the user list, and the audit log. The password check never sends the password. The browser hashes it with SHA-1 and sends the first five hex characters, which is the k-anonymity scheme Have I Been Pwned made popular, implemented here against a small local list.

## What is not finished

The phishing model is trained on 2,700 synthetic messages we wrote. The numbers in `models/evaluation.json` measure the pipeline on a held-out split of that same synthetic set, not accuracy against real phishing in the wild. Expect the real number to be worse, and expect false positives on legitimate marketing mail, which reads like phishing by design.

The breach data is a small synthetic set behind a `BreachProvider` interface. A licensed API can be plugged in without touching the rest of the app, but nobody has plugged one in.

Identity matching is a heuristic over what the user types in. It compares handles, display names, bios and account age. It does not query Instagram or X, so a high score means "this looks like impersonation", not "this is impersonation".

The Android side is a roadmap and one reference collector for device posture, written against official APIs. There is no Android app.

Nothing here has had an independent penetration test. We ran the test suite, read the code, and fixed what we found, and that is a different thing.

There is no LICENSE file. The five of us have not agreed on one yet, and picking a licence for other people's work is not a call one person should make quietly.

## Documentation

`docs/ARCHITECTURE.md` is the technical map: request flow, the module boundaries, the data model, and why the risk engine is shaped the way it is. `docs/THREAT_MODEL.md` lists what the app defends against and what it explicitly does not. `docs/TEST_PLAN.md` describes what the tests cover. `docs/AI_MODEL.md` has the model details and the evaluation numbers. `docs/ANDROID_ROADMAP.md` is the plan for the phone agent. The rest of `docs/` is the thesis material, most of it in Arabic: the proposal, the defence guide, the API catalogue, the data dictionary and the chapter drafts.

## Team

Mohamed Ahmed Gouda, Amir Karim, Ahmed Diaa, Abdullah Mohamed, Mohamed Essam.

Elsewedy University of Technology, Network and Cyber Security.
