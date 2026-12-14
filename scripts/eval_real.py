"""Evaluate phishing models on the FROZEN real test set and write a reproducible report.

    python scripts/split_frozen.py build --input data/real/raw/*.csv --test-sources SRC_A
    python scripts/eval_real.py [--with-feedback] [--pred xlmr=reports/xlmr_test_preds.csv]

Experiments
  E0  current shipped model (trained on SYNTHETIC data), untouched      -> the synthetic-to-real gap
  E1  same pipeline retrained on REAL train data                        -> what real data alone buys
  E3  synthetic + real train data                                       -> does synthetic still help?
  --pred NAME=file.csv  any external model (e.g. scripts/finetune_transformer.py) scored through identical metrics
Each is reported twice: ML text model alone, and the full hybrid (ML + rules + URL analysis, as deployed).
Operating points: production (hybrid >= 35/100, ML >= 0.5) and a threshold tuned on VALIDATION only.
The test set is never used for fitting or threshold selection.
"""
import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd

from app import config
from app.services import evaluation as ev
from app.services import phishing as ph
from app.services.dataset_utils import has_url, leak_key, read_corpus

PROD_THRESHOLD = {"hybrid": config.FLAG_THRESHOLD / 100, "ml": 0.5}


def fit_pipeline(texts, labels):
    return ph.build_pipeline().fit(list(texts), list(labels))


def score_ml(model, texts):
    return model.predict_proba(list(texts))[:, 1]


def score_hybrid(texts, ml_fn):
    return np.array([ph.analyze_message(t, ml_fn=ml_fn, explain=False)["score"] / 100 for t in texts])


def trio(model, texts):
    """ML-only and hybrid score arrays for one fitted pipeline (or the shipped model when model is None)."""
    if model is None:
        shipped = ph.get_model()
        ml_fn = lambda t: float(shipped.predict_proba([t])[0, 1])  # noqa: E731
        ml = score_ml(shipped, texts)
    else:
        ml_fn = lambda t: float(model.predict_proba([t])[0, 1])  # noqa: E731
        ml = score_ml(model, texts)
    return {"ml": ml, "hybrid": score_hybrid(texts, ml_fn)}


def slice_masks(df):
    masks = {"overall": np.ones(len(df), bool)}
    for lang in sorted(df["lang"].unique()):
        masks[f"lang={lang}"] = (df["lang"] == lang).to_numpy()
    for d in sorted(x for x in df["dialect"].unique() if x):
        masks[f"dialect={d}"] = (df["dialect"] == d).to_numpy()
    url = df["text"].map(has_url).to_numpy()
    masks["has_url"], masks["no_url"] = url, ~url
    for s in sorted(df["source"].unique()):
        masks[f"source={s}"] = (df["source"] == s).to_numpy()
    return {k: m for k, m in masks.items() if m.sum() >= 10 and 0 < df.loc[m, "label"].sum() < m.sum()}


def evaluate_model(name, kind, test, scores, val_scores, y_val, n_boot):
    y = test["label"].to_numpy()
    groups = test["group"].to_numpy()
    res = {"kind": kind, "operating_points": {}}
    points = {"production": PROD_THRESHOLD[kind]}
    if val_scores is not None:
        points["val_tuned"] = ev.tune_threshold(y_val, val_scores)["threshold"]
    for pname, thr in points.items():
        per_slice = {}
        for sname, m in slice_masks(test).items():
            per_slice[sname] = ev.full_report(y[m], scores[m], thr, groups=groups[m],
                                              n_boot=n_boot if sname == "overall" else 0)
        res["operating_points"][pname] = {"threshold": float(thr), "slices": per_slice}
    res["reliability"] = ev.reliability_table(y, scores)
    return res


def dump_errors(path, test, scores, thr, top=25):
    d = test.assign(score=scores, pred=(scores >= thr).astype(int))
    fp = d[(d.label == 0) & (d.pred == 1)].sort_values("score", ascending=False).head(top).assign(error="false_positive")
    fn = d[(d.label == 1) & (d.pred == 0)].sort_values("score").head(top).assign(error="false_negative")
    pd.concat([fp, fn])[["error", "score", "lang", "source", "dialect", "text"]].to_csv(path, index=False, lineterminator="\n")


def fmt_ci(v, ci):
    return f"{v:.3f} [{ci[0]:.3f}, {ci[1]:.3f}]" if ci and not np.isnan(ci[0]) else f"{v:.3f}"


def markdown(report):
    L = [f"# Real-data evaluation ({report['created_at'][:10]})", "",
         f"Frozen test set: **{report['test']['rows']} rows**, sha256 `{report['test_sha256'][:16]}…`. "
         "Thresholds are fixed in advance (production) or tuned on validation only. Intervals: 95% bootstrap, "
         "resampling whole groups.", ""]
    if report.get("synthetic_reference"):
        s = report["synthetic_reference"]
        L += [f"Reference (synthetic grouped-CV, from `models/evaluation.json`): ML F1 {s['ml_f1']:.3f}, hybrid F1 {s['hybrid_f1']:.3f}. "
              "Compare with E0 below to read the synthetic-to-real gap.", ""]
    for point in ("production", "val_tuned"):
        L += [f"## Operating point: {point}", "",
              "| Model | thr | P | R | F1 [95% CI] | PR-AUC [95% CI] | R@FPR1% | ECE | Brier |", "|---|---|---|---|---|---|---|---|---|"]
        for name, r in report["models"].items():
            op = r["operating_points"].get(point)
            if not op:
                continue
            o = op["slices"]["overall"]
            a, b = o["at_threshold"], o.get("bootstrap", {})
            L.append(f"| {name} | {op['threshold']:.2f} | {a['precision']:.3f} | {a['recall']:.3f} | "
                     f"{fmt_ci(a['f1'], b.get('f1_ci95'))} | {fmt_ci(o['pr_auc'], b.get('pr_auc_ci95'))} | "
                     f"{o['recall_at_fpr_1pct']['recall']:.3f} | {o['ece']:.3f} | {o['brier']:.3f} |")
        L.append("")
    L += ["## Per-slice F1 at the production threshold", ""]
    names = list(report["models"])
    slices = list(next(iter(report["models"].values()))["operating_points"]["production"]["slices"])
    L += ["| Slice | n | " + " | ".join(names) + " |", "|---|---|" + "---|" * len(names)]
    for s in slices:
        n = next(iter(report["models"].values()))["operating_points"]["production"]["slices"][s]["n"]
        cells = [f"{report['models'][m]['operating_points']['production']['slices'].get(s, {}).get('at_threshold', {}).get('f1', float('nan')):.3f}" for m in names]
        L.append(f"| {s} | {n} | " + " | ".join(cells) + " |")
    L += ["", "Hybrid scores are ranking scores, not calibrated probabilities: read their ECE/Brier as indicative only.",
          "False-positive / false-negative examples: `reports/errors_<model>.csv`."]
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", default="data/real/train.csv")
    ap.add_argument("--val", default="data/real/val.csv")
    ap.add_argument("--test", default="data/frozen/test.csv")
    ap.add_argument("--feedback", default="data/real/feedback_train.csv")
    ap.add_argument("--with-feedback", action="store_true", help="add approved user reports to the real training data")
    ap.add_argument("--pred", action="append", default=[], metavar="NAME=CSV", help="external predictions: row_id,score(0-1)")
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--out-json", default="models/real_evaluation.json")
    ap.add_argument("--out-md", default="reports/REAL_EVALUATION.md")
    ap.add_argument("--skip-verify", action="store_true")
    a = ap.parse_args()
    R = lambda p: config.ROOT / p  # noqa: E731

    if not a.skip_verify:
        v = subprocess.run([sys.executable, str(R("scripts/split_frozen.py")), "verify"], capture_output=True, text=True)
        print(v.stdout.strip() or v.stderr.strip())
        if v.returncode:
            sys.exit("Refusing to evaluate: frozen test set check failed.")
    manifest = json.loads(R("data/frozen/MANIFEST.json").read_text(encoding="utf-8"))
    test, val = read_corpus(R(a.test)), read_corpus(R(a.val))
    if "row_id" not in test.columns:
        test.insert(0, "row_id", [f"t{i:05d}" for i in range(len(test))])
    train = read_corpus(R(a.train))
    if a.with_feedback and R(a.feedback).exists():
        train = pd.concat([train, read_corpus(R(a.feedback))], ignore_index=True)
    synth = ph.load_dataset()
    synth_df = pd.DataFrame({"text": synth["text"], "label": (synth["label"] == "phishing").astype(int)})

    texts, y_val = test["text"].tolist(), val["label"].to_numpy()
    synth_keys = {leak_key(t) for t in synth_df["text"]}
    contaminated = int(sum(leak_key(t) in synth_keys for t in texts))
    if contaminated:
        print(f"WARNING: {contaminated} test row(s) also occur in the synthetic training set: E0/E3 are inflated.")
    runs = {}
    runs["E0 shipped (synthetic)"] = (trio(None, texts), trio(None, val["text"].tolist()))
    m1 = fit_pipeline(train["text"], train["label"])
    runs["E1 real-only"] = (trio(m1, texts), trio(m1, val["text"].tolist()))
    mix = pd.concat([synth_df, train[["text", "label"]]], ignore_index=True)
    m3 = fit_pipeline(mix["text"], mix["label"])
    runs["E3 synthetic+real"] = (trio(m3, texts), trio(m3, val["text"].tolist()))

    models, score_store = {}, {}
    for name, (ts, vs) in runs.items():
        for kind in ("ml", "hybrid"):
            key = f"{name} / {kind}"
            models[key] = evaluate_model(key, kind, test, ts[kind], vs[kind], y_val, a.n_boot)
            score_store[key] = ts[kind]
    for spec in a.pred:
        name, path = spec.split("=", 1)
        p = pd.read_csv(R(path)).set_index("row_id")["score"]
        s = test["row_id"].map(p).to_numpy(dtype=float)
        if np.isnan(s).any():
            sys.exit(f"{path}: missing predictions for {int(np.isnan(s).sum())} test row_id(s)")
        models[f"{name} / ml"] = evaluate_model(name, "ml", test, s, None, y_val, a.n_boot)
        score_store[f"{name} / ml"] = s

    reference = None
    ref_path = config.MODEL_DIR / "evaluation.json"
    if ref_path.exists():
        e = json.loads(ref_path.read_text(encoding="utf-8"))
        reference = {"ml_f1": e["grouped_cv_unseen_scenarios_ml_only"]["f1"], "hybrid_f1": e["hybrid_ml_rules_flag_at_35"]["f1"]}
    report = {"created_at": datetime.now(timezone.utc).isoformat(), "test_sha256": manifest["test_sha256"],
              "test": manifest["test"], "train_rows_real": int(len(train)), "with_feedback": bool(a.with_feedback),
              "synthetic_reference": reference, "test_rows_in_synthetic_training_set": contaminated, "models": models}
    R(a.out_json).write_text(json.dumps(report, indent=2, ensure_ascii=False, default=float), encoding="utf-8")
    R(a.out_md).parent.mkdir(parents=True, exist_ok=True)
    R(a.out_md).write_text(markdown(report), encoding="utf-8")
    for key in ("E0 shipped (synthetic) / hybrid", "E1 real-only / hybrid"):
        dump_errors(R("reports") / f"errors_{key.split(' ')[0]}_hybrid.csv", test, score_store[key], PROD_THRESHOLD["hybrid"])
    print(markdown(report))


if __name__ == "__main__":
    main()
