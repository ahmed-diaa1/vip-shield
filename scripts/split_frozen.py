"""Build the real-data train / validation / FROZEN test split, or verify that the frozen test set is intact.

    python scripts/split_frozen.py build  --input data/real/raw/*.csv --test-sources SRC_A,SRC_B
    python scripts/split_frozen.py verify

Input CSV columns: text, label (phishing|legitimate|1|0), and optionally source, lang (ar|en), group, dialect
(msa|egyptian|...). `group` ties rows that must never be separated (a message and its translation).

Rules enforced here (see docs/REAL_DATA_PROTOCOL.md):
  * every source must be listed in data/sources.csv WITH a licence  (provenance)
  * the test set is made of WHOLE SOURCES (source-based split), never a random slice of a training source
  * exact / near duplicates (same normalised text) are removed globally; conflicting labels are dropped
  * anything sharing a group or a leakage key with the test set is removed from train/val
  * the test file is write-once: a SHA-256 manifest is stored and `verify` fails if the file changes
  * PII is scrubbed by default (app.services.dataset_utils.scrub_pii)
"""
import argparse
import glob
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd

from app import config
from app.services.dataset_utils import has_url, leak_key, read_corpus, scrub_pii

ROOT = config.ROOT
LABEL = {1: "phishing", 0: "legitimate"}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_registry(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"Missing source registry: {path} (copy data/sources.example.csv and fill it in)")
    reg = pd.read_csv(path, dtype=str, keep_default_na=False)
    if "source" not in reg.columns or "license" not in reg.columns:
        sys.exit("Registry needs at least the columns: source, license")
    return {r["source"]: r for _, r in reg.iterrows()}


def summarise(df: pd.DataFrame) -> dict:
    return {"rows": int(len(df)),
            "by_label": {LABEL[int(k)]: int(v) for k, v in df["label"].value_counts().items()},
            "by_lang": {k: int(v) for k, v in df["lang"].value_counts().items()},
            "by_source": {k: int(v) for k, v in df["source"].value_counts().items()},
            "by_dialect": {k: int(v) for k, v in df[df["dialect"] != ""]["dialect"].value_counts().items()},
            "with_url": int(df["text"].map(has_url).sum())}


def out_frame(df: pd.DataFrame, with_row_id: bool = False) -> pd.DataFrame:
    d = df.copy()
    d["label"] = d["label"].map(LABEL)
    cols = ["text", "label", "lang", "source", "group", "dialect"]
    if with_row_id:
        d.insert(0, "row_id", [f"t{i:05d}" for i in range(len(d))])
        cols = ["row_id"] + cols
    return d[cols]


def build(a):
    outdir, frozen = ROOT / a.outdir, ROOT / a.frozen_dir
    manifest_path = frozen / "MANIFEST.json"
    if manifest_path.exists() and not a.force:
        sys.exit(f"{manifest_path} already exists: the frozen test set is write-once. "
                 "Use --force only if you are deliberately starting a NEW evaluation epoch (and say so in the thesis).")
    files = sorted({f for pat in a.input for f in glob.glob(pat)})
    if not files:
        sys.exit("No input files matched.")
    df = pd.concat([read_corpus(f) for f in files], ignore_index=True)

    registry = load_registry(ROOT / a.registry)
    bad = sorted(s for s in df["source"].unique() if s not in registry or not str(registry[s]["license"]).strip())
    if bad:
        sys.exit(f"Sources without a registry entry / licence: {bad}. Fill data/sources.csv first.")
    test_sources = [s.strip() for s in a.test_sources.split(",") if s.strip()]
    unknown = [s for s in test_sources if s not in set(df["source"])]
    if unknown or not test_sources:
        sys.exit(f"--test-sources must name sources present in the data. Unknown: {unknown}. Present: {sorted(df['source'].unique())}")

    report = {"input_files": [Path(f).name for f in files], "rows_in": int(len(df))}
    if not a.no_scrub:
        scrubbed = [scrub_pii(t) for t in df["text"]]
        df["text"] = [s[0] for s in scrubbed]
        report["pii_scrubbed_rows"] = int(sum(1 for _, c in scrubbed if set(c) - {"url", "number"}))
    df = df[df["text"].str.len() >= 5].copy()
    df["key"] = df["text"].map(leak_key)

    # conflicting labels for the same normalised text = label noise: drop all copies
    nunq = df.groupby("key")["label"].transform("nunique")
    report["dropped_conflicting_labels"] = int((nunq > 1).sum())
    df = df[nunq == 1]
    before = len(df)
    df = df.drop_duplicates("key", keep="first")
    report["dropped_duplicates"] = int(before - len(df))

    df = df.reset_index(drop=True)
    df["group"] = [g if g else f"row{i}" for i, g in enumerate(df["group"])]
    test = df[df["source"].isin(test_sources)].copy()
    pool = df[~df["source"].isin(test_sources)].copy()
    leaked = pool["group"].isin(set(test["group"])) | pool["key"].isin(set(test["key"]))
    report["removed_from_train_for_overlap_with_test"] = int(leaked.sum())
    pool = pool[~leaked]

    from sklearn.model_selection import GroupShuffleSplit
    tr_i, va_i = next(GroupShuffleSplit(n_splits=1, test_size=a.val_fraction, random_state=a.seed)
                      .split(pool, groups=pool["group"]))
    train, val = pool.iloc[tr_i], pool.iloc[va_i]
    for name, part in (("train", train), ("val", val), ("test", test)):
        if part["label"].nunique() < 2:
            sys.exit(f"The {name} split has a single class: choose different --test-sources or add data.")

    outdir.mkdir(parents=True, exist_ok=True)
    frozen.mkdir(parents=True, exist_ok=True)
    out_frame(train).to_csv(outdir / "train.csv", index=False, lineterminator="\n")
    out_frame(val).to_csv(outdir / "val.csv", index=False, lineterminator="\n")
    test_path = frozen / "test.csv"
    out_frame(test, with_row_id=True).to_csv(test_path, index=False, lineterminator="\n")
    (frozen / "test_keys.txt").write_text("\n".join(sorted(set(test["key"]))) + "\n", encoding="utf-8")

    warnings = []
    for lang, n in test["lang"].value_counts().items():
        if n < 200:
            warnings.append(f"only {n} '{lang}' test rows: confidence intervals will be wide (aim for >= 200 per slice)")
    if not (test["dialect"] == "egyptian").any():
        warnings.append("no test rows tagged dialect=egyptian: the Egyptian-dialect claim cannot be evaluated")
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(), "seed": a.seed, "val_fraction": a.val_fraction,
        "test_sources": test_sources, "test_sha256": sha256_file(test_path),
        "test_keys_sha256": sha256_file(frozen / "test_keys.txt"),
        "registry_sha256": sha256_file(ROOT / a.registry),
        "build_report": report, "warnings": warnings,
        "train": summarise(train), "val": summarise(val), "test": summarise(test),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("test_sha256", "build_report", "warnings")}, indent=2, ensure_ascii=False))
    print(f"train={len(train)} val={len(val)} test={len(test)} -> commit {manifest_path.relative_to(ROOT)}")


def verify(a):
    frozen, outdir = ROOT / a.frozen_dir, ROOT / a.outdir
    mp = frozen / "MANIFEST.json"
    if not mp.exists():
        sys.exit("No MANIFEST.json: nothing frozen yet.")
    m = json.loads(mp.read_text(encoding="utf-8"))
    problems = []
    if sha256_file(frozen / "test.csv") != m["test_sha256"]:
        problems.append("test.csv does not match the manifest hash (the frozen test set was modified)")
    keys_path = frozen / "test_keys.txt"
    if sha256_file(keys_path) != m["test_keys_sha256"]:
        problems.append("test_keys.txt does not match the manifest hash")
    test_keys = set(keys_path.read_text(encoding="utf-8").split())
    for name in ("train.csv", "val.csv", "feedback_train.csv"):
        p = outdir / name
        if p.exists():
            overlap = sum(1 for t in pd.read_csv(p, dtype=str, keep_default_na=False)["text"] if leak_key(t) in test_keys)
            if overlap:
                problems.append(f"{name}: {overlap} row(s) share a leakage key with the frozen test set")
    if problems:
        print("FROZEN TEST SET CHECK FAILED:\n - " + "\n - ".join(problems))
        sys.exit(1)
    print(f"OK: frozen test set intact (sha256 {m['test_sha256'][:16]}…), no train/val/feedback leakage.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--input", nargs="+", required=True, help="CSV files or globs")
    b.add_argument("--test-sources", required=True, help="comma-separated source names held out as the frozen test set")
    b.add_argument("--registry", default="data/sources.csv")
    b.add_argument("--val-fraction", type=float, default=0.15)
    b.add_argument("--seed", type=int, default=7)
    b.add_argument("--no-scrub", action="store_true", help="skip PII scrubbing (not recommended)")
    b.add_argument("--force", action="store_true")
    for sp in (b, sub.add_parser("verify")):
        sp.add_argument("--outdir", default="data/real")
        sp.add_argument("--frozen-dir", default="data/frozen")
    a = ap.parse_args()
    build(a) if a.cmd == "build" else verify(a)


if __name__ == "__main__":
    main()
