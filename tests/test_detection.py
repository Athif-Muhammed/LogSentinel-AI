"""Tests for YAML config validation and rule-based detection boundaries."""

from __future__ import annotations

import pandas as pd
import pytest

from logsentinel.config import DetectionConfig, load_config
from logsentinel.detection.rules import RuleBasedDetector
from logsentinel.features.extractor import FEATURE_COLUMNS, METADATA_COLUMNS


def _make_feature_row(**overrides) -> pd.DataFrame:
    base = {c: 0.0 for c in FEATURE_COLUMNS}
    base["window_start"] = "2026-12-18 08:00:00"
    base["entity"] = "198.51.100.20"
    base["primary_service"] = "ssh"
    base.update(overrides)
    return pd.DataFrame([base], columns=METADATA_COLUMNS + FEATURE_COLUMNS)


def test_normal_occasional_failure_does_not_trigger_alert():
    detector = RuleBasedDetector(DetectionConfig())
    # 1 legitimate typo failure + 2 successes should NOT trigger brute-force or repeated-failure rules
    df = _make_feature_row(
        total_events=3,
        ssh_total_attempts=3,
        ssh_failed_attempts=1,
        ssh_success_attempts=2,
        ssh_failure_ratio=0.3333,
        ssh_unique_usernames=1,
        ssh_peak_failures_5m=1,
    )
    assert detector.detect(df) == []


def test_ssh_brute_force_and_spray_threshold_boundaries():
    detector = RuleBasedDetector(DetectionConfig())
    df_bf = _make_feature_row(
        total_events=8,
        ssh_total_attempts=8,
        ssh_failed_attempts=8,
        ssh_failure_ratio=1.0,
        ssh_unique_usernames=1,
        ssh_peak_failures_5m=8,
    )
    incidents = detector.detect(df_bf)
    assert any(i.incident_type == "ssh_brute_force" and i.severity == "HIGH" for i in incidents)

    df_spray = _make_feature_row(
        total_events=6,
        ssh_total_attempts=6,
        ssh_failed_attempts=6,
        ssh_failure_ratio=1.0,
        ssh_unique_usernames=6,
        ssh_peak_failures_5m=6,
    )
    spray_inc = detector.detect(df_spray)
    assert any(i.incident_type == "ssh_password_spray" for i in spray_inc)


def test_nginx_gateway_and_system_oom_rules():
    detector = RuleBasedDetector(DetectionConfig())
    df_gw = _make_feature_row(
        entity="192.0.2.30",
        primary_service="nginx",
        total_events=5,
        nginx_total_requests=5,
        nginx_error_count=4,
        nginx_error_ratio=0.8,
        nginx_server_error_count=4,
        nginx_gateway_error_count=4,
        nginx_max_response_time=6.2,
    )
    gw_inc = detector.detect(df_gw)
    assert any(i.incident_type == "nginx_gateway_failure" for i in gw_inc)

    df_oom = _make_feature_row(
        entity="host:prod-web-01",
        primary_service="system",
        total_events=2,
        system_oom_events=1,
        system_disk_warnings=1,
    )
    sys_inc = detector.detect(df_oom)
    assert any(i.incident_type == "system_oom_event" and i.severity == "CRITICAL" for i in sys_inc)
    assert any(i.incident_type == "system_disk_warning" for i in sys_inc)


def test_invalid_config_raises_value_error(tmp_path):
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("ml:\n  contamination: 0.99\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(bad_cfg)
