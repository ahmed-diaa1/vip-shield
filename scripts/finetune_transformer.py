"""Fine-tune a multilingual encoder and write test-set predictions for scripts/eval_real.py (--pred).

    pip install torch transformers            # NOT in requirements.txt: heavy, optional
    python scripts/finetune_transformer.py --model xlm-roberta-base --name xlmr
    python scripts/eval_real.py --pred xlmr=reports/xlmr_test_preds.csv

Other sensible --model values: bert-base-multilingual-cased, UBC-NLP/MARBERTv2 (Arabic incl. dialects).
Protocol: fit on data/real/train.csv (+ feedback_train.csv with --with-feedback), select the epoch on
data/real/val.csv, and only then score the frozen test set. The test set never influences training.

STATUS: written but NOT executed in the sandbox this project was prepared in (no GPU/torch, no model hub access).
Run it once on a small --max-train to confirm your environment before a full run.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import pandas as pd

from app import config
from app.services.dataset_utils import read_corpus


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="xlm-roberta-base")
    ap.add_argument("--name", default="xlmr")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-len", type=int, default=128)
    ap.add_argument("--max-train", type=int, default=0, help="debug: use only the first N training rows")
    ap.add_argument("--with-feedback", action="store_true")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError:
        sys.exit("This script needs `pip install torch transformers`.")

    R = lambda p: config.ROOT / p  # noqa: E731
    train, val, test = read_corpus(R("data/real/train.csv")), read_corpus(R("data/real/val.csv")), read_corpus(R("data/frozen/test.csv"))
    test_ids = pd.read_csv(R("data/frozen/test.csv"), dtype=str, keep_default_na=False)["row_id"]
    if a.with_feedback and R("data/real/feedback_train.csv").exists():
        train = pd.concat([train, read_corpus(R("data/real/feedback_train.csv"))], ignore_index=True)
    if a.max_train:
        train = train.head(a.max_train)

    torch.manual_seed(a.seed)
    tok = AutoTokenizer.from_pretrained(a.model)
    model = AutoModelForSequenceClassification.from_pretrained(a.model, num_labels=2)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(dev)

    def batches(texts, labels=None, shuffle=False):
        idx = np.random.default_rng(a.seed).permutation(len(texts)) if shuffle else np.arange(len(texts))
        for i in range(0, len(idx), a.batch):
            b = idx[i:i + a.batch]
            enc = tok([texts[j] for j in b], truncation=True, max_length=a.max_len, padding=True, return_tensors="pt").to(dev)
            yield enc, (torch.tensor([labels[j] for j in b]).to(dev) if labels is not None else None)

    def predict(texts):
        model.eval()
        out = []
        with torch.no_grad():
            for enc, _ in batches(texts):
                out.append(torch.softmax(model(**enc).logits, -1)[:, 1].cpu().numpy())
        return np.concatenate(out)

    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=0.01)
    best_f1, best_state = -1.0, None
    for epoch in range(a.epochs):
        model.train()
        for enc, y in batches(train["text"].tolist(), train["label"].tolist(), shuffle=True):
            loss = model(**enc, labels=y).loss
            loss.backward()
            opt.step()
            opt.zero_grad()
        p = predict(val["text"].tolist()) >= 0.5
        yv = val["label"].to_numpy()
        tp, fp, fn = int(((p == 1) & (yv == 1)).sum()), int(((p == 1) & (yv == 0)).sum()), int(((p == 0) & (yv == 1)).sum())
        f1 = 2 * tp / max(2 * tp + fp + fn, 1)
        print(f"epoch {epoch + 1}: validation F1 {f1:.3f}")
        if f1 > best_f1:
            best_f1, best_state = f1, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    out = R("reports") / f"{a.name}_test_preds.csv"
    out.parent.mkdir(exist_ok=True)
    pd.DataFrame({"row_id": test_ids, "score": predict(test["text"].tolist())}).to_csv(out, index=False, lineterminator="\n")
    print(f"wrote {out} (best validation F1 {best_f1:.3f})")


if __name__ == "__main__":
    main()
