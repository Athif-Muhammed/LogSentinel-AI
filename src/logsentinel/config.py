"""Configuration loading and validation for LogSentinel AI."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "configs" / "detection.yaml"


@dataclass
class FeatureEngineeringConfig:
    window_minutes: int = 5


@dataclass
class SSHRulesConfig:
    brute_force_failures_threshold: int = 8
    repeated_failures_threshold: int = 4
    password_spray_unique_users_threshold: int = 5
    invalid_user_attempts_threshold: int = 4
    high_failure_ratio_threshold: float = 0.75
    high_failure_ratio_min_attempts: int = 6


@dataclass
class NginxRulesConfig:
    excessive_requests_threshold: int = 60
    elevated_error_ratio_threshold: float = 0.35
    elevated_error_min_requests: int = 15
    gateway_error_count_threshold: int = 3
    slow_response_seconds_threshold: float = 2.5


@dataclass
class SystemRulesConfig:
    service_failure_threshold: int = 2
    disk_warning_threshold: int = 1
    oom_event_threshold: int = 1


@dataclass
class MLConfig:
    contamination: float = 0.12
    n_estimators: int = 150
    random_state: int = 42
    anomaly_score_threshold: float = 0.0


@dataclass
class HybridConfig:
    rule_weight: float = 0.6
    ml_weight: float = 0.4
    severity_thresholds: dict[str, int] = field(
        default_factory=lambda: {"critical": 80, "high": 60, "medium": 40, "low": 20}
    )


@dataclass
class DetectionConfig:
    feature_engineering: FeatureEngineeringConfig = field(default_factory=FeatureEngineeringConfig)
    ssh_rules: SSHRulesConfig = field(default_factory=SSHRulesConfig)
    nginx_rules: NginxRulesConfig = field(default_factory=NginxRulesConfig)
    system_rules: SystemRulesConfig = field(default_factory=SystemRulesConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    hybrid: HybridConfig = field(default_factory=HybridConfig)


def _validate_positive_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"Configuration '{name}' must be a positive integer, got {value!r}")
    return value


def _validate_ratio(value: Any, name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not (0.0 <= value <= 1.0):
        raise ValueError(f"Configuration '{name}' must be between 0.0 and 1.0, got {value!r}")
    return float(value)


def load_config(config_path: str | Path | None = None) -> DetectionConfig:
    """Load and validate detection configuration from a YAML file.

    Falls back to ``configs/detection.yaml`` if present, otherwise uses built-in defaults.
    """
    path = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    if not path.exists():
        if config_path is not None:
            raise FileNotFoundError(f"Configuration file not found: {path}")
        return DetectionConfig()

    with path.open("r", encoding="utf-8") as fh:
        raw: dict[str, Any] = yaml.safe_load(fh) or {}

    if not isinstance(raw, dict):
        raise ValueError(f"Configuration root must be a mapping, got {type(raw).__name__}")

    fe_raw = raw.get("feature_engineering", {})
    fe = FeatureEngineeringConfig(
        window_minutes=_validate_positive_int(
            fe_raw.get("window_minutes", 5), "feature_engineering.window_minutes"
        )
    )

    ssh_raw = raw.get("ssh_rules", {})
    ssh = SSHRulesConfig(
        brute_force_failures_threshold=_validate_positive_int(
            ssh_raw.get("brute_force_failures_threshold", 8),
            "ssh_rules.brute_force_failures_threshold",
        ),
        repeated_failures_threshold=_validate_positive_int(
            ssh_raw.get("repeated_failures_threshold", 4),
            "ssh_rules.repeated_failures_threshold",
        ),
        password_spray_unique_users_threshold=_validate_positive_int(
            ssh_raw.get("password_spray_unique_users_threshold", 5),
            "ssh_rules.password_spray_unique_users_threshold",
        ),
        invalid_user_attempts_threshold=_validate_positive_int(
            ssh_raw.get("invalid_user_attempts_threshold", 4),
            "ssh_rules.invalid_user_attempts_threshold",
        ),
        high_failure_ratio_threshold=_validate_ratio(
            ssh_raw.get("high_failure_ratio_threshold", 0.75),
            "ssh_rules.high_failure_ratio_threshold",
        ),
        high_failure_ratio_min_attempts=_validate_positive_int(
            ssh_raw.get("high_failure_ratio_min_attempts", 6),
            "ssh_rules.high_failure_ratio_min_attempts",
        ),
    )

    ng_raw = raw.get("nginx_rules", {})
    nginx = NginxRulesConfig(
        excessive_requests_threshold=_validate_positive_int(
            ng_raw.get("excessive_requests_threshold", 60),
            "nginx_rules.excessive_requests_threshold",
        ),
        elevated_error_ratio_threshold=_validate_ratio(
            ng_raw.get("elevated_error_ratio_threshold", 0.35),
            "nginx_rules.elevated_error_ratio_threshold",
        ),
        elevated_error_min_requests=_validate_positive_int(
            ng_raw.get("elevated_error_min_requests", 15),
            "nginx_rules.elevated_error_min_requests",
        ),
        gateway_error_count_threshold=_validate_positive_int(
            ng_raw.get("gateway_error_count_threshold", 3),
            "nginx_rules.gateway_error_count_threshold",
        ),
        slow_response_seconds_threshold=float(ng_raw.get("slow_response_seconds_threshold", 2.5)),
    )
    if nginx.slow_response_seconds_threshold <= 0:
        raise ValueError("nginx_rules.slow_response_seconds_threshold must be positive")

    sys_raw = raw.get("system_rules", {})
    system = SystemRulesConfig(
        service_failure_threshold=_validate_positive_int(
            sys_raw.get("service_failure_threshold", 2),
            "system_rules.service_failure_threshold",
        ),
        disk_warning_threshold=_validate_positive_int(
            sys_raw.get("disk_warning_threshold", 1),
            "system_rules.disk_warning_threshold",
        ),
        oom_event_threshold=_validate_positive_int(
            sys_raw.get("oom_event_threshold", 1),
            "system_rules.oom_event_threshold",
        ),
    )

    ml_raw = raw.get("ml", {})
    contamination = float(ml_raw.get("contamination", 0.12))
    if not (0.0 < contamination <= 0.5):
        raise ValueError(f"ml.contamination must be in (0, 0.5], got {contamination!r}")
    ml = MLConfig(
        contamination=contamination,
        n_estimators=_validate_positive_int(ml_raw.get("n_estimators", 150), "ml.n_estimators"),
        random_state=int(ml_raw.get("random_state", 42)),
        anomaly_score_threshold=float(ml_raw.get("anomaly_score_threshold", 0.0)),
    )

    hy_raw = raw.get("hybrid", {})
    rule_w = _validate_ratio(hy_raw.get("rule_weight", 0.6), "hybrid.rule_weight")
    ml_w = _validate_ratio(hy_raw.get("ml_weight", 0.4), "hybrid.ml_weight")
    if abs((rule_w + ml_w) - 1.0) > 1e-6:
        raise ValueError("hybrid.rule_weight + hybrid.ml_weight must equal 1.0")
    sev_thresh = hy_raw.get(
        "severity_thresholds", {"critical": 80, "high": 60, "medium": 40, "low": 20}
    )
    hybrid = HybridConfig(
        rule_weight=rule_w,
        ml_weight=ml_w,
        severity_thresholds={str(k): int(v) for k, v in sev_thresh.items()},
    )

    return DetectionConfig(
        feature_engineering=fe,
        ssh_rules=ssh,
        nginx_rules=nginx,
        system_rules=system,
        ml=ml,
        hybrid=hybrid,
    )
