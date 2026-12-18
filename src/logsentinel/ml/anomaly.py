"""Unsupervised anomaly detection pipeline using Scikit-learn Isolation Forest."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from logsentinel.features.extractor import FEATURE_COLUMNS


class AnomalyDetector:
    """Isolation Forest anomaly detection wrapper with preprocessing and persistence."""

    def __init__(
        self,
        contamination: float = 0.12,
        n_estimators: int = 150,
        random_state: int = 42,
        feature_columns: list[str] | None = None,
    ) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.feature_columns = list(feature_columns or FEATURE_COLUMNS)
        self.pipeline: Pipeline = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                (
                    "model",
                    IsolationForest(
                        n_estimators=self.n_estimators,
                        contamination=self.contamination,
                        random_state=self.random_state,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        self.is_fitted: bool = False

    def _prepare_matrix(self, features_df: pd.DataFrame) -> pd.DataFrame:
        missing = [c for c in self.feature_columns if c not in features_df.columns]
        if missing:
            raise ValueError(f"Missing required feature columns: {missing}")
        return features_df[self.feature_columns].apply(pd.to_numeric, errors="coerce")

    def fit(self, features_df: pd.DataFrame) -> AnomalyDetector:
        """Fit the preprocessing + Isolation Forest pipeline on numeric features."""
        if features_df.empty:
            raise ValueError("Cannot train AnomalyDetector on an empty feature DataFrame")
        x_mat = self._prepare_matrix(features_df)
        self.pipeline.fit(x_mat)
        self.is_fitted = True
        return self

    def predict(self, features_df: pd.DataFrame) -> pd.DataFrame:
        """Run inference and return anomaly_score (higher = more anomalous) and is_anomaly (0/1).

        Note: ``anomaly_score`` is ``-decision_function(X)`` from Isolation Forest.
        It is an uncalibrated relative anomaly score, NOT a probability.
        """
        if not self.is_fitted:
            raise RuntimeError("AnomalyDetector must be fitted or loaded before calling predict()")
        if features_df.empty:
            return pd.DataFrame(columns=["anomaly_score", "is_anomaly"])

        x_mat = self._prepare_matrix(features_df)
        # decision_function > 0 means inlier, < 0 means outlier; negate so higher = more anomalous
        raw_scores = -self.pipeline.decision_function(x_mat)
        preds = self.pipeline.predict(x_mat)
        is_anom = (preds == -1).astype(int)

        return pd.DataFrame(
            {
                "anomaly_score": np.round(raw_scores, 6),
                "is_anomaly": is_anom,
            },
            index=features_df.index,
        )

    def save(self, model_path: str | Path) -> Path:
        """Persist the fitted detector to disk using Joblib."""
        if not self.is_fitted:
            raise RuntimeError("Cannot save an unfitted AnomalyDetector")
        path = Path(model_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "pipeline": self.pipeline,
            "feature_columns": self.feature_columns,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
        }
        joblib.dump(payload, path)
        return path

    @classmethod
    def load(cls, model_path: str | Path) -> AnomalyDetector:
        """Load a previously saved AnomalyDetector from disk."""
        path = Path(model_path)
        if not path.exists():
            raise FileNotFoundError(f"Model file not found: {path}")
        payload = joblib.load(path)
        detector = cls(
            contamination=payload["contamination"],
            n_estimators=payload["n_estimators"],
            random_state=payload["random_state"],
            feature_columns=payload["feature_columns"],
        )
        detector.pipeline = payload["pipeline"]
        detector.is_fitted = True
        return detector
