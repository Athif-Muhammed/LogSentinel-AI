"""Hybrid incident analysis combining rule-based detection and Isolation Forest scores."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from logsentinel.config import DetectionConfig
from logsentinel.detection.recommendations import get_recommendations
from logsentinel.detection.rules import SEVERITY_RANK, Incident, RuleBasedDetector


@dataclass
class HybridAnalysisResult:
    """Container for unified hybrid incidents, window-level scores, and summary."""

    incidents: list[Incident]
    window_results: pd.DataFrame
    summary: dict[str, Any]


def _ml_score_to_risk_index(anomaly_score: float, is_anomaly: int) -> float:
    """Convert uncalibrated Isolation Forest anomaly score into a 0-100 heuristic index.

    This is NOT a calibrated probability; it is a bounded monotonic scaling used solely
    to combine ML outlier strength with rule-based severity.
    """
    if is_anomaly == 1:
        val = 55.0 + max(0.0, anomaly_score) * 180.0
    else:
        val = 20.0 + anomaly_score * 80.0
    return round(float(np.clip(val, 0.0, 100.0)), 2)


def _score_to_severity(score: float, thresholds: dict[str, int]) -> str:
    if score >= thresholds.get("critical", 80):
        return "CRITICAL"
    if score >= thresholds.get("high", 60):
        return "HIGH"
    if score >= thresholds.get("medium", 40):
        return "MEDIUM"
    if score >= thresholds.get("low", 20):
        return "LOW"
    return "NORMAL"


class HybridAnalyzer:
    """Combines RuleBasedDetector and AnomalyDetector outputs transparently."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()
        self.rule_detector = RuleBasedDetector(self.config)

    def analyze(
        self,
        features_df: pd.DataFrame,
        ml_predictions: pd.DataFrame | None = None,
    ) -> HybridAnalysisResult:
        """Merge rule-based incidents and ML anomaly predictions into unified incidents."""
        if features_df.empty:
            return HybridAnalysisResult(
                incidents=[],
                window_results=pd.DataFrame(),
                summary={
                    "total_windows": 0,
                    "total_incidents": 0,
                    "rule_incidents": 0,
                    "ml_only_incidents": 0,
                    "hybrid_incidents": 0,
                    "critical_incidents": 0,
                },
            )

        rule_incidents = self.rule_detector.detect(features_df)
        rule_map: dict[tuple[str, str], list[Incident]] = {}
        for inc in rule_incidents:
            rule_map.setdefault((inc.window_start, inc.entity), []).append(inc)

        if ml_predictions is None or ml_predictions.empty:
            ml_scores = np.zeros(len(features_df), dtype=float)
            ml_flags = np.zeros(len(features_df), dtype=int)
        else:
            ml_scores = ml_predictions["anomaly_score"].to_numpy(dtype=float)
            ml_flags = ml_predictions["is_anomaly"].to_numpy(dtype=int)

        rule_w = self.config.hybrid.rule_weight
        ml_w = self.config.hybrid.ml_weight
        thresh = self.config.hybrid.severity_thresholds

        unified_incidents: list[Incident] = []
        window_rows: list[dict[str, Any]] = []
        next_id = 1

        for idx, (_, row) in enumerate(features_df.iterrows()):
            ws = str(row["window_start"])
            entity = str(row["entity"])
            primary_svc = str(row.get("primary_service", "unknown"))
            src_ip = None if entity.startswith("host:") else entity

            anom_score = float(ml_scores[idx])
            is_ml_anom = int(ml_flags[idx])
            ml_risk = _ml_score_to_risk_index(anom_score, is_ml_anom)

            matched_rules = rule_map.get((ws, entity), [])
            has_rule = len(matched_rules) > 0

            if has_rule:
                max_rule_risk = max(inc.risk_score for inc in matched_rules)
                weighted = rule_w * max_rule_risk + ml_w * ml_risk
                if is_ml_anom == 1:
                    combined_risk = min(100.0, max(max_rule_risk, weighted) + 8.0)
                    source = "HYBRID"
                else:
                    combined_risk = max(max_rule_risk * 0.9, weighted)
                    source = "RULE"

                for inc in matched_rules:
                    sev = _score_to_severity(combined_risk, thresh)
                    if SEVERITY_RANK.get(inc.severity, 0) > SEVERITY_RANK.get(sev, 0):
                        sev = inc.severity
                    unified_incidents.append(
                        Incident(
                            incident_id=f"INC-{next_id:04d}",
                            timestamp=inc.timestamp,
                            incident_type=inc.incident_type,
                            affected_service=inc.affected_service,
                            source_ip=inc.source_ip,
                            severity=sev,
                            supporting_evidence=(
                                f"{inc.supporting_evidence} | ml_anomaly_score={anom_score:.4f} "
                                f"(ml_flagged={bool(is_ml_anom)})"
                            ),
                            triggered_rule=inc.triggered_rule,
                            explanation=inc.explanation,
                            recommendations=inc.recommendations,
                            detection_source=source,
                            risk_score=round(combined_risk, 2),
                            window_start=ws,
                            entity=entity,
                        )
                    )
                    next_id += 1
                hybrid_flag = 1
            elif is_ml_anom == 1:
                combined_risk = round(ml_risk, 2)
                sev = _score_to_severity(combined_risk, thresh)
                if sev == "NORMAL":
                    sev = "LOW"
                unified_incidents.append(
                    Incident(
                        incident_id=f"INC-{next_id:04d}",
                        timestamp=ws,
                        incident_type="ml_behavioral_anomaly",
                        affected_service=primary_svc,
                        source_ip=src_ip,
                        severity=sev,
                        supporting_evidence=(
                            f"ml_anomaly_score={anom_score:.4f} (uncalibrated), "
                            f"total_events={int(row['total_events'])}, "
                            f"ssh_failed={int(row['ssh_failed_attempts'])}, "
                            f"nginx_err_ratio={float(row['nginx_error_ratio']):.2f}"
                        ),
                        triggered_rule="IsolationForest(is_anomaly == 1)",
                        explanation=(
                            f"Statistical outlier detected for {entity} in {primary_svc} traffic; "
                            f"no deterministic rule threshold was exceeded, so manual review is recommended."
                        ),
                        recommendations=get_recommendations("ml_anomaly"),
                        detection_source="ML",
                        risk_score=combined_risk,
                        window_start=ws,
                        entity=entity,
                    )
                )
                next_id += 1
                hybrid_flag = 1
            else:
                combined_risk = round(ml_w * ml_risk, 2)
                hybrid_flag = 0

            window_rows.append(
                {
                    "window_start": ws,
                    "entity": entity,
                    "primary_service": primary_svc,
                    "rule_flagged": int(has_rule),
                    "ml_flagged": is_ml_anom,
                    "ml_anomaly_score": round(anom_score, 6),
                    "hybrid_risk_score": round(combined_risk, 2),
                    "hybrid_flagged": hybrid_flag,
                }
            )

        unified_incidents.sort(key=lambda x: (-x.risk_score, x.timestamp))
        window_df = pd.DataFrame(window_rows)

        summary = {
            "total_windows": int(len(features_df)),
            "total_incidents": int(len(unified_incidents)),
            "rule_incidents": sum(1 for i in unified_incidents if i.detection_source == "RULE"),
            "ml_only_incidents": sum(1 for i in unified_incidents if i.detection_source == "ML"),
            "hybrid_incidents": sum(1 for i in unified_incidents if i.detection_source == "HYBRID"),
            "critical_incidents": sum(1 for i in unified_incidents if i.severity == "CRITICAL"),
            "high_incidents": sum(1 for i in unified_incidents if i.severity == "HIGH"),
        }

        return HybridAnalysisResult(
            incidents=unified_incidents,
            window_results=window_df,
            summary=summary,
        )
