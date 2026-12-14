"""Export admin-approved user reports into data/real/feedback_train.csv (training data only).

    python scripts/merge_feedback.py [--db path/to/vip_shield.db]

Safety rails: rows whose leakage key matches the frozen test set (or the validation set) are skipped, rows already
exported are not duplicated, and the output has no user identifiers.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd

from app import config
from app.services.dataset_utils import leak_key


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--outdir", default="data/real")
    ap.add_argument("--frozen-dir", default="data/frozen")
    a = ap.parse_args()
    if a.db:
        config.DB_PATH = Path(a.db)
    from app.services import feedback          # import after DB_PATH is final

    outdir, frozen = config.ROOT / a.outdir, config.ROOT / a.frozen_dir
    outdir.mkdir(parents=True, exist_ok=True)
    blocked = {}
    keys_file = frozen / "test_keys.txt"
    if keys_file.exists():
        blocked.update({k: "frozen test" for k in keys_file.read_text(encoding="utf-8").split()})
    val = outdir / "val.csv"
    if val.exists():
        blocked.update({leak_key(t): "validation" for t in pd.read_csv(val, dtype=str, keep_default_na=False)["text"]})

    target = outdir / "feedback_train.csv"
    existing = pd.read_csv(target, dtype=str, keep_default_na=False) if target.exists() else pd.DataFrame(
        columns=["text", "label", "lang", "source", "group", "dialect"])
    seen = {leak_key(t) for t in existing["text"]}

    new, skipped = [], {"frozen test": 0, "validation": 0, "already exported": 0}
    for r in feedback.approved_rows():
        k = r.pop("leak_key")
        if k in blocked:
            skipped[blocked[k]] += 1
        elif k in seen:
            skipped["already exported"] += 1
        else:
            seen.add(k)
            new.append(r)
    merged = pd.concat([existing, pd.DataFrame(new, columns=existing.columns)], ignore_index=True)
    merged.to_csv(target, index=False, lineterminator="\n")
    print(f"added {len(new)} approved report(s); skipped {skipped}; {target.name} now has {len(merged)} rows")


if __name__ == "__main__":
    main()
