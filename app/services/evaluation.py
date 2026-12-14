"""Evaluation primitives for the real-data protocol (pure functions, no I/O).

Scores are expected in [0, 1] (phishing probability). The hybrid score (0-100) is divided by 100 first;
note that it is a *ranking score*, not a calibrated probability, so its ECE/Brier are indicative only.
"""
from __future__ import annotations

import numpy as np


def _arr(a):
    return np.asarray(a, dtype=float)


def confusion(y, pred) -> dict:
    y, pred = np.asarray(y, dtype=int), np.asarray(pred, dtype=int)
    return {"tp": int(((y == 1) & (pred == 1)).sum()), "fp": int(((y == 0) & (pred == 1)).sum()),
            "fn": int(((y == 1) & (pred == 0)).sum()), "tn": int(((y == 0) & (pred == 0)).sum())}


def prf_from_confusion(c: dict) -> dict:
    p = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else 0.0
    r = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else 0.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"precision": p, "recall": r, "f1": f}


def average_precision(y, score) -> float:
    """PR-AUC as average precision (step-wise, no interpolation). NaN if one class is missing."""
    y, s = np.asarray(y, dtype=int), _arr(score)
    pos = int(y.sum())
    if pos == 0 or pos == len(y):
        return float("nan")
    order = np.argsort(-s, kind="mergesort")
    y_sorted, s_sorted = y[order], s[order]
    tp = np.cumsum(y_sorted)
    fp = np.cumsum(1 - y_sorted)
    # keep only the last index of each distinct score so ties are handled as one threshold
    distinct = np.r_[np.where(np.diff(s_sorted))[0], len(y) - 1]
    tp, fp = tp[distinct], fp[distinct]
    precision = tp / (tp + fp)
    recall = tp / pos
    recall_prev = np.r_[0.0, recall[:-1]]
    return float(np.sum((recall - recall_prev) * precision))


def roc_auc(y, score) -> float:
    y, s = np.asarray(y, dtype=int), _arr(score)
    n1, n0 = int(y.sum()), int(len(y) - y.sum())
    if n1 == 0 or n0 == 0:
        return float("nan")
    ranks = _rankdata(s)
    return float((ranks[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def _rankdata(a):
    order = np.argsort(a, kind="mergesort")
    ranks = np.empty(len(a))
    sorted_a = a[order]
    i = 0
    while i < len(a):
        j = i
        while j + 1 < len(a) and sorted_a[j + 1] == sorted_a[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def recall_at_fpr(y, score, max_fpr: float = 0.01) -> dict:
    """Best recall reachable while the false-positive rate stays <= max_fpr (what a user feels as 'false alarms')."""
    y, s = np.asarray(y, dtype=int), _arr(score)
    neg, pos = int((y == 0).sum()), int((y == 1).sum())
    if neg == 0 or pos == 0:
        return {"recall": float("nan"), "threshold": None, "fpr": float("nan")}
    best = {"recall": 0.0, "threshold": float("inf"), "fpr": 0.0}
    for thr in np.unique(s)[::-1]:
        pred = s >= thr
        fpr = float(((pred) & (y == 0)).sum() / neg)
        if fpr > max_fpr:
            break
        rec = float(((pred) & (y == 1)).sum() / pos)
        if rec >= best["recall"]:
            best = {"recall": rec, "threshold": float(thr), "fpr": fpr}
    return best


def brier(y, score) -> float:
    y, s = np.asarray(y, dtype=float), np.clip(_arr(score), 0, 1)
    return float(np.mean((s - y) ** 2))


def ece(y, score, bins: int = 10) -> float:
    """Expected calibration error with equal-width bins."""
    y, s = np.asarray(y, dtype=float), np.clip(_arr(score), 0, 1)
    edges = np.linspace(0, 1, bins + 1)
    idx = np.clip(np.digitize(s, edges[1:-1]), 0, bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(y[m].mean() - s[m].mean())
    return float(total)


def reliability_table(y, score, bins: int = 10) -> list[dict]:
    y, s = np.asarray(y, dtype=float), np.clip(_arr(score), 0, 1)
    edges = np.linspace(0, 1, bins + 1)
    idx = np.clip(np.digitize(s, edges[1:-1]), 0, bins - 1)
    out = []
    for b in range(bins):
        m = idx == b
        out.append({"bin": f"{edges[b]:.1f}-{edges[b + 1]:.1f}", "n": int(m.sum()),
                    "mean_score": float(s[m].mean()) if m.any() else None,
                    "frac_phishing": float(y[m].mean()) if m.any() else None})
    return out


def tune_threshold(y, score, grid=None) -> dict:
    """Threshold maximising F1. Call ONLY on validation data, never on the frozen test set."""
    y, s = np.asarray(y, dtype=int), _arr(score)
    grid = np.unique(s) if grid is None else _arr(grid)
    best = {"threshold": 0.5, "f1": -1.0}
    for thr in grid:
        f = prf_from_confusion(confusion(y, s >= thr))["f1"]
        if f > best["f1"]:
            best = {"threshold": float(thr), "f1": float(f)}
    return best


def metrics_at(y, score, threshold: float) -> dict:
    c = confusion(y, _arr(score) >= threshold)
    return {**prf_from_confusion(c), "confusion": c, "threshold": float(threshold), "n": int(len(y))}


def bootstrap_ci(y, score, threshold: float, n_boot: int = 1000, seed: int = 7, groups=None) -> dict:
    """95% percentile CI for F1 (at `threshold`) and PR-AUC. With `groups`, whole groups are resampled
    (e.g. parallel translations), which gives honest, wider intervals than row-level resampling."""
    rng = np.random.default_rng(seed)
    y, s = np.asarray(y, dtype=int), _arr(score)
    n = len(y)
    if groups is None:
        units = [np.array([i]) for i in range(n)]
    else:
        g = np.asarray(groups)
        units = [np.where(g == k)[0] for k in np.unique(g)]
    f1s, aps = [], []
    for _ in range(n_boot):
        pick = rng.integers(0, len(units), len(units))
        idx = np.concatenate([units[i] for i in pick])
        yb, sb = y[idx], s[idx]
        f1s.append(prf_from_confusion(confusion(yb, sb >= threshold))["f1"])
        ap = average_precision(yb, sb)
        if not np.isnan(ap):
            aps.append(ap)
    q = lambda v: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] if v else [float("nan")] * 2  # noqa: E731
    return {"f1_ci95": q(f1s), "pr_auc_ci95": q(aps), "n_boot": n_boot, "resampled": "groups" if groups is not None else "rows"}


def full_report(y, score, threshold: float, groups=None, n_boot: int = 1000) -> dict:
    """Everything reported for one model on one slice."""
    y = np.asarray(y, dtype=int)
    s = _arr(score)
    out = {
        "at_threshold": metrics_at(y, s, threshold),
        "pr_auc": average_precision(y, s),
        "roc_auc": roc_auc(y, s),
        "recall_at_fpr_1pct": recall_at_fpr(y, s, 0.01),
        "brier": brier(y, s), "ece": ece(y, s),
        "positives": int(y.sum()), "n": int(len(y)),
    }
    if n_boot and len(y) >= 20:
        out["bootstrap"] = bootstrap_ci(y, s, threshold, n_boot=n_boot, groups=groups)
    return out
