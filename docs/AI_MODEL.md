# AI / ML Model

## Pipeline
`preprocess` (Unicode NFKC, Arabic normalization: diacritics/tatweel removed, أإآ→ا, ى→ي, ة→ه; URLs and long numbers masked) → **word 1-2-gram TF-IDF + char 2-5-gram TF-IDF** → **Logistic Regression** (class-balanced). Char n-grams give robustness to Arabic morphology and obfuscation (`v3rify`).

## Hybrid decision
`text = 0.7·ML + 0.3·rules`; links refine it: `0.75·text + 0.25·worst link`, with a floor of 70 when a link is clearly malicious (look-alike, punycode, IP host). Rules are bilingual regex indicators with a *negation guard* ("never share this code" is not flagged).

## Explainability (XAI)
Occlusion attribution: each word is removed in turn and the drop in phishing probability is reported ("this word added +12 points"). Rule and URL indicators are shown in plain language beside it, so the user sees *why*.

## Dataset (synthetic: read this)
`scripts/build_dataset.py` generates 2,700 rows from 60 hand-written scenario families (30 phishing / 30 legitimate, English + Arabic incl. Egyptian dialect), with hard negatives such as genuine OTP notices, bank alerts, password-reset notices and invoices. It teaches and tests the *pipeline*; it is **not** real-world data.

## Evaluation (`python scripts/train_phishing_model.py` → `models/evaluation.json`)
| Setting | Precision | Recall | F1 |
|---|---|---|---|
| Random 6-fold CV (leaky: same templates in train and test) | 1.00 | 1.00 | 1.00 |
| **Scenario-grouped 6-fold CV (unseen scam types, translations grouped), ML only** | 0.78 | 0.75 | 0.77 |
| **Same, hybrid ML+rules flagged at ≥35 (MEDIUM+)** | 0.79 | 0.80 | 0.79 |
| Same, flagged at ≥70 (HIGH) | 1.00 | 0.15 | 0.26 |
| Rules only, ≥35 | 1.00 | 0.14 | 0.24 |

Reading it honestly:
* The 100% figure is an artefact of leakage. The grouped numbers are the meaningful ones, and they are still on synthetic data.
* Text alone rarely reaches HIGH for unseen scams; the MEDIUM band ("suspicious: verify") carries most detections. Links push scores up sharply.
* Hardest unseen scenarios: CEO fraud, login alerts, invoices. These need more diverse real training data.
* Hand-written rules were written after seeing the scenarios, so the rules/hybrid rows are optimistic.

## Measured caveat on the synthetic corpus
After the same normalisation the model uses (links and numbers masked), the 2,700 rows collapse to about 900 distinct texts:
the effective sample is roughly a third of the nominal size. Another reason the grouped-CV figures above are optimistic.

## Path to a defensible claim
**Implemented in Phase 1:** see `docs/REAL_DATA_PROTOCOL.md` (frozen source-based test set, `scripts/eval_real.py`, calibration,
bootstrap CIs, per-language/dialect slices, error export, optional transformer comparison). What remains is collecting the licensed data.

1. Replace the corpus with licensed, de-identified real data (public SMS-spam/phishing-email corpora plus Arabic collections); document licences.
2. Time- or source-based splits; tune thresholds on validation only; freeze the test set.
3. Compare Linear SVM, Naive Bayes and a small multilingual transformer (e.g. fine-tuned multilingual encoder) against this baseline; keep the explainable model if the gap is small.
4. Report false-positive examples, per-language results and calibration.

## Safety
Text only. No link is fetched, no attachment opened. Models retrain automatically if the scikit-learn version differs from the saved file.
