"""Tests for time-windowed feature engineering and leakage prevention."""

from __future__ import annotations

import pandas as pd

from logsentinel.features.extractor import (
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    export_features_csv,
    extract_window_features,
)
from logsentinel.parsers.unified import parse_log_lines


def test_feature_extraction_and_window_boundaries(tmp_path):
    lines = [
        "Dec 18 08:01:00 web01 sshd[1]: Failed password for root from 203.0.113.50 port 1001 ssh2",
        "Dec 18 08:04:59 web01 sshd[2]: Failed password for admin from 203.0.113.50 port 1002 ssh2",
        "Dec 18 08:05:00 web01 sshd[3]: Accepted publickey for alice from 203.0.113.50 port 1003 ssh2",
        '192.0.2.10 - - [18/Dec/2026:08:02:00 +0000] "GET / HTTP/1.1" 200 500 "-" "curl" rt=0.100',
        '192.0.2.10 - - [18/Dec/2026:08:03:00 +0000] "GET /api HTTP/1.1" 502 500 "-" "curl" rt=3.500',
    ]
    events_df, _ = parse_log_lines(lines, log_type="auto")
    feat_df = extract_window_features(events_df, window_minutes=5)

    # 203.0.113.50 spans 08:00 and 08:05 windows; 192.0.2.10 is in 08:00 window
    assert len(feat_df) == 3
    for col in METADATA_COLUMNS + FEATURE_COLUMNS:
        assert col in feat_df.columns
    assert "source_ip" not in FEATURE_COLUMNS
    assert "is_anomalous" not in FEATURE_COLUMNS

    w1_ssh = feat_df[
        (feat_df["entity"] == "203.0.113.50") & (feat_df["ssh_failed_attempts"] == 2)
    ].iloc[0]
    assert w1_ssh["ssh_unique_usernames"] == 2
    assert w1_ssh["ssh_failure_ratio"] == 1.0

    w1_ng = feat_df[feat_df["entity"] == "192.0.2.10"].iloc[0]
    assert w1_ng["nginx_total_requests"] == 2
    assert w1_ng["nginx_gateway_error_count"] == 1
    assert w1_ng["nginx_max_response_time"] == 3.5

    out_csv = export_features_csv(feat_df, tmp_path / "features.csv")
    assert out_csv.exists()


def test_empty_events_returns_empty_features():
    empty_feat = extract_window_features(pd.DataFrame())
    assert empty_feat.empty
    assert list(empty_feat.columns) == METADATA_COLUMNS + FEATURE_COLUMNS
