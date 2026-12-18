"""Tests for Isolation Forest training, persistence, inference, and evaluation."""

from __future__ import annotations

import numpy as np

from logsentinel.features.extractor import attach_window_labels, extract_window_features
from logsentinel.ml.anomaly import AnomalyDetector
from logsentinel.ml.evaluation import compare_detectors, compute_classification_metrics
from logsentinel.parsers.unified import parse_log_directory
from logsentinel.utils.synthetic_generator import generate_synthetic_logs


def test_ml_train_save_load_and_evaluate(tmp_path):
    raw_dir = tmp_path / "raw"
    generate_synthetic_logs(raw_dir, total_events=800, seed=123)
    events_df, _ = parse_log_directory(raw_dir)
    features_df = extract_window_features(events_df, window_minutes=5)

    detector = AnomalyDetector(contamination=0.12, n_estimators=50, random_state=42)
    detector.fit(features_df)
    preds1 = detector.predict(features_df)

    model_path = detector.save(tmp_path / "model.joblib")
    loaded = AnomalyDetector.load(model_path)
    preds2 = loaded.predict(features_df)

    assert len(preds1) == len(features_df)
    assert np.allclose(preds1["anomaly_score"], preds2["anomaly_score"])
    assert (preds1["is_anomaly"] == preds2["is_anomaly"]).all()

    import pandas as pd

    labels_df = pd.read_csv(raw_dir / "labels.csv")
    y_true = attach_window_labels(features_df, labels_df, window_minutes=5)
    metrics = compute_classification_metrics(y_true, preds1["is_anomaly"], preds1["anomaly_score"])
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert metrics["tn"] + metrics["fp"] + metrics["fn"] + metrics["tp"] == len(y_true)

    comp = compare_detectors(
        y_true=y_true,
        rule_preds=preds1["is_anomaly"],
        ml_preds=preds1["is_anomaly"],
        ml_scores=preds1["anomaly_score"],
        hybrid_preds=preds1["is_anomaly"],
        hybrid_scores=preds1["anomaly_score"],
    )
    assert len(comp) == 3
