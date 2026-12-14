"""Train + evaluate the phishing text model, then save it with an honest evaluation report.

Two evaluations are reported on purpose:
  * grouped CV  - whole scenario families are held out (the model must generalize to unseen scams)
  * random CV   - leaky split, shown only to demonstrate how much it overestimates performance
The data is synthetic (see scripts/build_dataset.py): neither number is real-world accuracy.

    python scripts/train_phishing_model.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
from sklearn.base import clone
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import GroupKFold, StratifiedKFold

from app import config
from app.services import phishing as ph
from app.services.phishing import build_pipeline, load_dataset, rule_indicators


def prf(y, pred):
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"precision": round(float(p), 3), "recall": round(float(r), 3), "f1": round(float(f), 3),
            "accuracy": round(float((tp + tn) / len(y)), 3),
            "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def cross_val(df, splitter, groups=None):
    """Return labels, hard predictions and phishing probabilities (out-of-fold)."""
    X, y = df["text"].to_numpy(), (df["label"] == "phishing").astype(int).to_numpy()
    pred = np.zeros(len(df), dtype=int)
    proba = np.zeros(len(df))
    for tr, te in splitter.split(X, y, groups):
        m = clone(build_pipeline()).fit(X[tr], y[tr])
        pred[te] = m.predict(X[te])
        proba[te] = m.predict_proba(X[te])[:, 1]
    return y, pred, proba


def main():
    df = load_dataset().reset_index(drop=True)
    # Group by SCENARIO across languages (en_invoice + ar_invoice together) so a translation of a
    # held-out scam can never sit in the training folds.
    scenario = df["family"].str.split("_", n=1).str[1]
    groups = scenario.to_numpy()

    y, pred_g, proba_g = cross_val(df, GroupKFold(n_splits=6), groups)
    _, pred_r, _ = cross_val(df, StratifiedKFold(n_splits=6, shuffle=True, random_state=7))
    rule_scores = np.array([rule_indicators(t)[1] for t in df["text"]])
    pred_rules = (rule_scores >= 35).astype(int)
    # Production blend (text-only part): 0.7 * ML + 0.3 * rules, flagged when >= 35 (MEDIUM or above)
    hybrid = 0.7 * proba_g * 100 + 0.3 * rule_scores
    pred_hybrid = (hybrid >= 35).astype(int)
    pred_hybrid_high = (hybrid >= 70).astype(int)

    per_family = {}
    fam_col = df["family"].to_numpy()
    for fam in sorted(df["family"].unique()):
        idx = (fam_col == fam)
        per_family[fam] = {"label": df.loc[idx, "label"].iloc[0], "n": int(idx.sum()),
                           "correct_rate": round(float((pred_g[idx] == y[idx]).mean()), 3)}
    by_lang = {lang: prf(y[(df["lang"] == lang).to_numpy()], pred_g[(df["lang"] == lang).to_numpy()])
               for lang in ("en", "ar")}
    weakest = sorted(per_family.items(), key=lambda kv: kv[1]["correct_rate"])[:6]

    report = {
        "dataset": {"file": ph.DATASET.name, "rows": int(len(df)), "families": int(df["family"].nunique()),
                    "phishing_rows": int(y.sum()), "legitimate_rows": int(len(y) - y.sum()),
                    "synthetic": True},
        "grouped_cv_unseen_scenarios_ml_only": prf(y, pred_g),
        "grouped_cv_by_language": by_lang,
        "random_cv_leaky": prf(y, pred_r),
        "hybrid_ml_rules_flag_at_35": prf(y, pred_hybrid),
        "hybrid_ml_rules_flag_at_70": prf(y, pred_hybrid_high),
        "rules_only_baseline": prf(y, pred_rules),
        "weakest_families_grouped_cv": [{"family": k, **v} for k, v in weakest],
        "per_family": per_family,
        "warning": ("Synthetic template data: all numbers demonstrate the methodology only. "
                    "Re-run with a real, licensed, de-identified corpus before making accuracy claims."),
    }
    config.MODEL_DIR.mkdir(exist_ok=True)
    (config.MODEL_DIR / "evaluation.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    ph.train_and_save()
    print(json.dumps({k: v for k, v in report.items() if k != "per_family"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
