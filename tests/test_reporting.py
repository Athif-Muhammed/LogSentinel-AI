"""Tests for hybrid incident analysis and XSS-safe CSV/JSON/HTML reporting."""

from __future__ import annotations

import json

from logsentinel.detection.rules import Incident
from logsentinel.features.extractor import extract_window_features
from logsentinel.ml.anomaly import AnomalyDetector
from logsentinel.parsers.unified import parse_log_directory
from logsentinel.reporting.exporter import (
    export_html_report,
    export_incidents_csv,
    export_incidents_json,
)
from logsentinel.reporting.hybrid import HybridAnalyzer
from logsentinel.utils.synthetic_generator import generate_synthetic_logs


def test_hybrid_and_report_exports_escape_html(tmp_path):
    raw_dir = tmp_path / "raw"
    generate_synthetic_logs(raw_dir, total_events=500, seed=7)
    events_df, stats = parse_log_directory(raw_dir)
    features_df = extract_window_features(events_df, window_minutes=5)

    detector = AnomalyDetector(contamination=0.12, n_estimators=50, random_state=7).fit(features_df)
    ml_preds = detector.predict(features_df)

    result = HybridAnalyzer().analyze(features_df, ml_preds)
    assert result.summary["total_windows"] == len(features_df)
    assert result.summary["total_incidents"] >= 1

    # Inject a test incident containing <script> to verify HTML escaping
    xss_inc = Incident(
        incident_id="INC-9999",
        timestamp="2026-12-18 08:00:00",
        incident_type="test_xss",
        affected_service="nginx",
        source_ip="192.0.2.1",
        severity="LOW",
        supporting_evidence="<script>alert(1)</script>",
        triggered_rule="test",
        explanation="<b>escaped</b>",
        recommendations=["sudo nginx -t"],
    )
    all_inc = [xss_inc] + result.incidents

    csv_p = export_incidents_csv(all_inc, tmp_path / "out.csv")
    json_p = export_incidents_json(all_inc, result.summary, tmp_path / "out.json")
    html_p = export_html_report(all_inc, result.summary, stats.to_dict(), tmp_path / "out.html")

    assert csv_p.exists()
    parsed_json = json.loads(json_p.read_text(encoding="utf-8"))
    assert parsed_json["summary"]["total_windows"] == len(features_df)

    html_text = html_p.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
