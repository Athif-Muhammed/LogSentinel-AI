"""Time-windowed feature engineering for LogSentinel AI.

Strictly separates metadata/identifiers (``window_start``, ``entity``) from numeric ML
features (``FEATURE_COLUMNS``) so raw IP addresses and ground-truth labels never leak
into machine learning models.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

FEATURE_COLUMNS: list[str] = [
    "total_events",
    "ssh_total_attempts",
    "ssh_failed_attempts",
    "ssh_success_attempts",
    "ssh_failure_ratio",
    "ssh_invalid_user_attempts",
    "ssh_unique_usernames",
    "ssh_peak_failures_5m",
    "nginx_total_requests",
    "nginx_error_count",
    "nginx_error_ratio",
    "nginx_server_error_count",
    "nginx_gateway_error_count",
    "nginx_mean_response_time",
    "nginx_max_response_time",
    "system_service_failures",
    "system_oom_events",
    "system_disk_warnings",
    "system_permission_errors",
]

METADATA_COLUMNS: list[str] = ["window_start", "entity", "primary_service"]


def extract_window_features(
    events_df: pd.DataFrame,
    window_minutes: int = 5,
) -> pd.DataFrame:
    """Aggregate normalized log events into time-windowed behavioral feature vectors.

    Args:
        events_df: Normalized DataFrame produced by ``parse_log_lines`` / ``parse_log_file``.
        window_minutes: Tumbling time-window size in minutes (must be >= 1).

    Returns:
        DataFrame containing ``METADATA_COLUMNS + FEATURE_COLUMNS``.
        Returns an empty DataFrame with those columns if ``events_df`` is empty.
    """
    if window_minutes < 1:
        raise ValueError(f"window_minutes must be >= 1, got {window_minutes}")

    all_cols = METADATA_COLUMNS + FEATURE_COLUMNS
    if events_df.empty:
        return pd.DataFrame(columns=all_cols)

    df = events_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["window_start"] = df["timestamp"].dt.floor(f"{window_minutes}min")
    df["entity"] = df["source_ip"].where(
        df["source_ip"].notna() & (df["source_ip"].astype(str) != ""),
        "host:" + df["hostname"].fillna("unknown").astype(str),
    )

    rows: list[dict] = []
    for (window_start, entity), grp in df.groupby(["window_start", "entity"], sort=True):
        ssh_grp = grp[grp["service"] == "ssh"]
        nginx_grp = grp[grp["service"] == "nginx"]
        sys_grp = grp[grp["service"] == "system"]

        ssh_total = int(len(ssh_grp))
        ssh_failed = int(ssh_grp["event_type"].isin(["ssh_auth_failure", "ssh_invalid_user"]).sum())
        ssh_success = int((ssh_grp["event_type"] == "ssh_auth_success").sum())
        ssh_invalid = int((ssh_grp["event_type"] == "ssh_invalid_user").sum())
        ssh_unique_users = int(ssh_grp["username"].dropna().nunique())
        ssh_fail_ratio = float(ssh_failed / ssh_total) if ssh_total > 0 else 0.0

        # Peak failures within any 5-minute sliding span inside this group
        if ssh_failed > 0:
            fail_ts = (
                ssh_grp.loc[
                    ssh_grp["event_type"].isin(["ssh_auth_failure", "ssh_invalid_user"]),
                    "timestamp",
                ]
                .sort_values()
                .reset_index(drop=True)
            )
            peak_5m = 1
            left = 0
            ts_ns = fail_ts.astype("int64").to_numpy()
            five_min_ns = 5 * 60 * 1_000_000_000
            for right in range(len(ts_ns)):
                while ts_ns[right] - ts_ns[left] > five_min_ns:
                    left += 1
                peak_5m = max(peak_5m, right - left + 1)
        else:
            peak_5m = 0

        nginx_total = int(len(nginx_grp))
        statuses = pd.to_numeric(nginx_grp["http_status"], errors="coerce")
        nginx_err_count = int((statuses >= 400).sum())
        nginx_5xx = int((statuses >= 500).sum())
        nginx_gw_err = int(
            (
                statuses.isin([502, 503, 504])
                | nginx_grp["event_type"].isin(["nginx_gateway_error", "nginx_upstream_error"])
            ).sum()
        )
        nginx_err_ratio = float(nginx_err_count / nginx_total) if nginx_total > 0 else 0.0

        rts = pd.to_numeric(nginx_grp["response_time"], errors="coerce").dropna()
        mean_rt = float(rts.mean()) if len(rts) > 0 else 0.0
        max_rt = float(rts.max()) if len(rts) > 0 else 0.0

        sys_failures = int((sys_grp["event_type"] == "service_failure").sum())
        sys_oom = int((sys_grp["event_type"] == "oom_event").sum())
        sys_disk = int((sys_grp["event_type"] == "disk_warning").sum())
        sys_perm = int((sys_grp["event_type"] == "permission_error").sum())

        primary_service = (
            str(grp["service"].mode().iloc[0]) if not grp["service"].empty else "unknown"
        )

        rows.append(
            {
                "window_start": window_start,
                "entity": str(entity),
                "primary_service": primary_service,
                "total_events": int(len(grp)),
                "ssh_total_attempts": ssh_total,
                "ssh_failed_attempts": ssh_failed,
                "ssh_success_attempts": ssh_success,
                "ssh_failure_ratio": round(ssh_fail_ratio, 4),
                "ssh_invalid_user_attempts": ssh_invalid,
                "ssh_unique_usernames": ssh_unique_users,
                "ssh_peak_failures_5m": int(peak_5m),
                "nginx_total_requests": nginx_total,
                "nginx_error_count": nginx_err_count,
                "nginx_error_ratio": round(nginx_err_ratio, 4),
                "nginx_server_error_count": nginx_5xx,
                "nginx_gateway_error_count": nginx_gw_err,
                "nginx_mean_response_time": round(mean_rt, 4),
                "nginx_max_response_time": round(max_rt, 4),
                "system_service_failures": sys_failures,
                "system_oom_events": sys_oom,
                "system_disk_warnings": sys_disk,
                "system_permission_errors": sys_perm,
            }
        )

    out_df = pd.DataFrame(rows, columns=all_cols)
    for col in FEATURE_COLUMNS:
        out_df[col] = pd.to_numeric(out_df[col], errors="coerce").fillna(0.0)
    return out_df


def attach_window_labels(
    features_df: pd.DataFrame,
    labels_df: pd.DataFrame,
    window_minutes: int = 5,
) -> pd.Series:
    """Align event-level ground-truth labels to feature windows for evaluation only.

    A window-entity pair is labeled anomalous (1) if any event in that window & entity
    has ``is_anomalous == 1``.
    """
    if features_df.empty:
        return pd.Series(dtype=int)

    lbl = labels_df.copy()
    lbl["timestamp"] = pd.to_datetime(lbl["timestamp"])
    lbl["window_start"] = lbl["timestamp"].dt.floor(f"{window_minutes}min")
    lbl["entity"] = lbl["source_ip"].where(
        lbl["source_ip"].notna() & (lbl["source_ip"].astype(str) != ""),
        "host:prod-web-01",
    )

    # For system events where hostname might vary, match by window_start if entity starts with host:
    ip_anom = (
        lbl[lbl["source_ip"].notna() & (lbl["source_ip"].astype(str) != "")]
        .groupby(["window_start", "source_ip"])["is_anomalous"]
        .max()
    )
    sys_anom = lbl[lbl["service"] == "system"].groupby("window_start")["is_anomalous"].max()

    y = np.zeros(len(features_df), dtype=int)
    for idx, row in features_df.iterrows():
        ws = row["window_start"]
        ent = str(row["entity"])
        if ent.startswith("host:"):
            y[idx] = int(sys_anom.get(ws, 0))
        else:
            y[idx] = int(ip_anom.get((ws, ent), 0))
    return pd.Series(y, index=features_df.index, name="is_anomalous")


def export_features_csv(features_df: pd.DataFrame, output_path: str | Path) -> Path:
    """Export processed feature DataFrame to CSV."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    features_df.to_csv(path, index=False)
    return path
