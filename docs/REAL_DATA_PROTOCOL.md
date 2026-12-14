# Real-Data Evaluation Protocol (Phase 1)

**الهدف / Goal.** Replace "accuracy on data I generated" with a claim the committee can check: performance on a
frozen, independent, licensed real-world test set, reproducible from one command sequence.

## 1. Pipeline at a glance
```
data/real/raw/*.csv ──► split_frozen.py build ──► data/real/train.csv, val.csv
 (licensed sources)         │  scrub PII · dedupe · source-based split   data/frozen/test.csv + MANIFEST.json (sha256)
 data/sources.csv           └─ refuses unlicensed sources                data/frozen/test_keys.txt
                                                                                   │
 app: "Report a wrong result" ─► admin review ─► merge_feedback.py ─► data/real/feedback_train.csv (never the test set)
                                                                                   ▼
                       eval_real.py  (verifies the freeze first) ──► models/real_evaluation.json, reports/REAL_EVALUATION.md
                       finetune_transformer.py ──► reports/<name>_test_preds.csv ──► eval_real.py --pred name=...
```
Commands:
```powershell
copy data\sources.example.csv data\sources.csv        # then describe every source + licence
py scripts\split_frozen.py build --input "data\real\raw\*.csv" --test-sources SRC_A,SRC_B
py scripts\split_frozen.py verify
py scripts\eval_real.py                               # add --with-feedback after approving user reports
```

## 2. Data collection and licensing
| Requirement | How it is enforced |
|---|---|
| Every source documented | `data/sources.csv` (source, description, url, license, accessed, redistributable). `split_frozen.py` aborts if a source has no row or an empty licence. |
| Arabic **and** English | Reported per language; the build warns below 200 test rows per language. |
| Egyptian dialect | Tag rows `dialect=egyptian`; a dedicated slice is reported. Collect a small consented set (target 200–300 messages) because public Arabic corpora are mostly MSA or translated. |
| Translations kept together | Give a message and its translation the same `group`; they can never be split across train/test, and bootstrap CIs resample whole groups. |
| Redistribution | If a licence forbids redistribution keep `data/real/*.csv` out of git (already in `.gitignore`); commit only `MANIFEST.json`. |

Candidate sources to evaluate (verify availability and licence yourself before use): an Arabic SMS phishing corpus with
URLs (≈16.5k messages, IJACSA 2025), the English–Arabic parallel phishing-email corpus (Salloum et al., 2023; derived
from IWSPA-AP, translated, licence per item), SmishTank (≈1.1k English smishing messages). Aggregated multi-source sets
that mix in synthetic augmentation may be used for training but **not** for the test set.

## 3. Test-set design (frozen)
1. **Source-based split.** The test set is whole sources, not a random slice of a training source, so it measures
   generalisation to a different distribution.
2. **Leakage removal.** All rows are keyed by the SHA-256 of the model-normalised text (links and codes masked). Duplicates
   are dropped globally, label-conflicting duplicates are dropped entirely, and any train/val row sharing a key or a
   `group` with the test set is removed.
3. **Write-once.** `MANIFEST.json` stores the SHA-256 of `test.csv` and `test_keys.txt`. `split_frozen.py build` refuses to
   overwrite an existing freeze (`--force` starts a new, declared epoch). `eval_real.py` runs `verify` first and refuses
   to evaluate a modified test set.
4. **Never tuned on.** Thresholds are fixed in advance (production: hybrid ≥ 35/100, ML ≥ 0.5) or tuned on validation only.
5. **User reports never enter the test set**: `merge_feedback.py` skips any approved report whose key matches the freeze.

## 4. Experiments and metrics
| ID | Model | Question answered |
|---|---|---|
| E0 | shipped model (synthetic training), untouched | How big is the synthetic→real gap? |
| E1 | same pipeline, real training data | What does real data alone buy? |
| E3 | synthetic + real | Does synthetic data still help? |
| E2 | multilingual transformer (`finetune_transformer.py`, via `--pred`) | Is the extra model worth losing explainability? |

Each is reported as ML-only and as the deployed hybrid (ML + rules + URL analysis).

* Headline: **F1, PR-AUC** (95% bootstrap CI, group-resampled), precision, recall.
* User-facing cost: **recall at 1% false-positive rate**.
* Probability quality: **ECE** (10 bins), **Brier**, reliability table. Hybrid scores are ranking scores, so their ECE is indicative only.
* Slices: language, dialect, with/without URL, per source. Error examples (top false positives/negatives) are exported to `reports/`.
* Contamination check: eval warns if test rows also occur in the synthetic training set (would inflate E0/E3).

**Interpreting results.** Report E0 next to the synthetic grouped-CV figure (F1 0.77/0.79): the difference is the finding.
If E1/E3/E2 beat E0 with non-overlapping CIs, real data matters; if the transformer's CI overlaps the TF-IDF model's,
keep the explainable model and say so.

## 5. Data handling and anonymisation plan
* **Scrubbing** (`scrub_pii`): e-mails, 14-digit national IDs, card numbers, phone numbers, @handles, every digit run of 4+
  (OTPs, amounts, account numbers) are replaced by tags; Arabic-Indic digits are normalised first; links are reduced to
  scheme + host (paths/queries often carry tokens) so the phishing-relevant domain survives.
* **Limits (state them in the defence):** personal *names* and free-text details are not removed automatically; scrubbing is
  best-effort. Mitigations: user sees the scrubbed text and can edit it before sending; a human reviews every report;
  public corpora are used as published.
* **Minimisation:** the app still never stores scanned messages. Only an explicit, consented report is stored (scrubbed text,
  both labels, language, timestamps), under its own table.
* **Access:** reviewers see text and labels, **not** who reported it. Exports carry no user id.
* **Erasure:** deleting an account cascades to its reports; `/api/me/export` includes them. Text already exported to
  `feedback_train.csv` is anonymised and cannot be traced back to the user (state this in the consent text).
* **Retention:** rejected reports should be purged after 30 days (add to the operations checklist); approved text is kept as training data.

## 6. Error-report feature
**UX.** After a phishing scan the user can open "Is this result wrong? Report it", sees *exactly* the scrubbed text, picks
the correct label, ticks a consent box and sends. Nothing is stored until they press send.

**Workflow.** `POST /api/feedback/preview` → `POST /api/feedback` (re-scrubbed server-side, scored by the current model,
duplicate-protected, rate-limited) → `GET /api/admin/feedback` (queue) → `POST /api/admin/feedback/{id}/review`
(approve/reject, audited) → `python scripts/merge_feedback.py` → `feedback_train.csv` → retrain/evaluate with `--with-feedback`.

**Table `feedback_reports`:** `text_scrubbed, text_hash, lang, model_score, model_label, user_label, consent=1, status,
reviewer_id, review_note, created_at, reviewed_at`, unique per (user, text).

**Review guidance.** Approve only when the corrected label is clearly right, the text contains no personal data, and it is
not an obvious duplicate of an existing example. Disagreements between model and reporter are the most valuable rows.

## 7. Acceptance criteria for Phase 1
- [ ] ≥ 2 licensed real sources registered; test set from held-out source(s); ≥ 200 test rows per language.
- [ ] `split_frozen.py verify` passes; manifest committed.
- [ ] `eval_real.py` produces `reports/REAL_EVALUATION.md` with CIs for E0, E1, E3 (+ E2 if run).
- [ ] Synthetic→real gap quantified (E0 vs the synthetic grouped-CV reference).
- [ ] At least one approved user report flows to `feedback_train.csv` and is included via `--with-feedback`.
