"""Evaluation metrics and model comparison utilities for LogSentinel AI."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    auc,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
)


def compute_classification_metrics(
    y_true: np.ndarray | pd.Series,
    y_pred: np.ndarray | pd.Series,
    y_scores: np.ndarray | pd.Series | None = None,
) -> dict[str, Any]:
    """Compute precision, recall, F1, confusion matrix, FPR, FNR, and PR-AUC."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)

    if len(yt) == 0:
        return {
            "support": 0,
            "positives": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0,
            "fpr": 0.0,
            "fnr": 0.0,
            "tn": 0,
            "fp": 0,
            "fn": 0,
            "tp": 0,
            "pr_auc": None,
        }

    cm = confusion_matrix(yt, yp, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    pr_auc: float | None = None
    pr_curve: dict[str, list[float]] | None = None
    if y_scores is not None and len(np.unique(yt)) > 1:
        ys = np.asarray(y_scores, dtype=float)
        prec_arr, rec_arr, _ = precision_recall_curve(yt, ys)
        pr_auc = round(float(auc(rec_arr, prec_arr)), 4)
        pr_curve = {
            "precision": [round(float(x), 4) for x in prec_arr],
            "recall": [round(float(x), 4) for x in rec_arr],
        }

    return {
        "support": int(len(yt)),
        "positives": int(yt.sum()),
        "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
        "f1_score": round(float(f1_score(yt, yp, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "pr_auc": pr_auc,
        "pr_curve": pr_curve,
    }


def compare_detectors(
    y_true: np.ndarray | pd.Series,
    rule_preds: np.ndarray | pd.Series,
    ml_preds: np.ndarray | pd.Series,
    ml_scores: np.ndarray | pd.Series,
    hybrid_preds: np.ndarray | pd.Series,
    hybrid_scores: np.ndarray | pd.Series,
) -> pd.DataFrame:
    """Compare Rule-Based, Isolation Forest, and Hybrid detectors side-by-side."""
    rows = []
    for name, preds, scores in [
        ("Rule-Based", rule_preds, None),
        ("Isolation Forest", ml_preds, ml_scores),
        ("Hybrid (Rule + ML)", hybrid_preds, hybrid_scores),
    ]:
        m = compute_classification_metrics(y_true, preds, scores)
        rows.append(
            {
                "detector": name,
                "precision": m["precision"],
                "recall": m["recall"],
                "f1_score": m["f1_score"],
                "fpr": m["fpr"],
                "fnr": m["fnr"],
                "tp": m["tp"],
                "fp": m["fp"],
                "fn": m["fn"],
                "tn": m["tn"],
                "pr_auc": m["pr_auc"],
            }
        )
    return pd.DataFrame(rows)
