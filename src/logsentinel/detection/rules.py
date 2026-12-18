"""Configurable rule-based security and operational incident detection engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from logsentinel.config import DetectionConfig

from .recommendations import get_recommendations

SEVERITY_RANK = {
    "NORMAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass
class Incident:
    """Structured security or operational incident record."""

    incident_id: str
    timestamp: str
    incident_type: str
    affected_service: str
    source_ip: str | None
    severity: str
    supporting_evidence: str
    triggered_rule: str
    explanation: str
    recommendations: list[str] = field(default_factory=list)
    detection_source: str = "RULE"
    risk_score: float = 0.0
    window_start: str = ""
    entity: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _severity_base_score(severity: str) -> float:
    return {"NORMAL": 10.0, "LOW": 30.0, "MEDIUM": 55.0, "HIGH": 75.0, "CRITICAL": 92.0}.get(
        severity, 40.0
    )


class RuleBasedDetector:
    """Evaluates time-windowed log features against configurable YAML thresholds."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    def detect(self, features_df: pd.DataFrame) -> list[Incident]:
        """Run all detection rules across feature windows and return detected incidents."""
        if features_df.empty:
            return []

        incidents: list[Incident] = []
        counter = 1
        ssh_cfg = self.config.ssh_rules
        ng_cfg = self.config.nginx_rules
        sys_cfg = self.config.system_rules

        for _, row in features_df.iterrows():
            ws = str(row["window_start"])
            entity = str(row["entity"])
            src_ip = None if entity.startswith("host:") else entity

            # --- SSH Rules ---
            ssh_total = int(row["ssh_total_attempts"])
            ssh_failed = int(row["ssh_failed_attempts"])
            ssh_invalid = int(row["ssh_invalid_user_attempts"])
            ssh_unique = int(row["ssh_unique_usernames"])
            ssh_ratio = float(row["ssh_failure_ratio"])
            ssh_peak = int(row["ssh_peak_failures_5m"])

            if (
                ssh_failed >= ssh_cfg.brute_force_failures_threshold
                or ssh_peak >= ssh_cfg.brute_force_failures_threshold
            ):
                sev = (
                    "CRITICAL"
                    if ssh_failed >= ssh_cfg.brute_force_failures_threshold * 2
                    else "HIGH"
                )
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "ssh_brute_force",
                        "ssh",
                        src_ip,
                        sev,
                        f"ssh_failed_attempts={ssh_failed}, ssh_peak_failures_5m={ssh_peak}, ssh_total={ssh_total}",
                        f"ssh_failed_attempts >= {ssh_cfg.brute_force_failures_threshold}",
                        f"Detected {ssh_failed} failed SSH authentication attempts from {entity} within the window, consistent with brute-force activity.",
                    )
                )
                counter += 1
            elif ssh_failed >= ssh_cfg.repeated_failures_threshold:
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "ssh_repeated_failures",
                        "ssh",
                        src_ip,
                        "MEDIUM",
                        f"ssh_failed_attempts={ssh_failed}, ssh_total={ssh_total}",
                        f"ssh_failed_attempts >= {ssh_cfg.repeated_failures_threshold}",
                        f"Observed {ssh_failed} repeated SSH authentication failures from {entity}; may indicate misconfigured client keys or early probing.",
                    )
                )
                counter += 1

            if (
                ssh_unique >= ssh_cfg.password_spray_unique_users_threshold
                and ssh_failed >= ssh_cfg.password_spray_unique_users_threshold
            ):
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "ssh_password_spray",
                        "ssh",
                        src_ip,
                        "HIGH",
                        f"ssh_unique_usernames={ssh_unique}, ssh_failed_attempts={ssh_failed}",
                        f"ssh_unique_usernames >= {ssh_cfg.password_spray_unique_users_threshold}",
                        f"Source {entity} attempted authentication across {ssh_unique} distinct usernames, matching a password-spraying pattern.",
                    )
                )
                counter += 1

            if ssh_invalid >= ssh_cfg.invalid_user_attempts_threshold:
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "ssh_user_probe",
                        "ssh",
                        src_ip,
                        "MEDIUM",
                        f"ssh_invalid_user_attempts={ssh_invalid}, ssh_unique_usernames={ssh_unique}",
                        f"ssh_invalid_user_attempts >= {ssh_cfg.invalid_user_attempts_threshold}",
                        f"Observed {ssh_invalid} SSH login attempts targeting non-existent usernames from {entity}.",
                    )
                )
                counter += 1

            if (
                ssh_total >= ssh_cfg.high_failure_ratio_min_attempts
                and ssh_ratio >= ssh_cfg.high_failure_ratio_threshold
                and ssh_failed < ssh_cfg.brute_force_failures_threshold
            ):
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "ssh_high_failure_ratio",
                        "ssh",
                        src_ip,
                        "MEDIUM",
                        f"ssh_failure_ratio={ssh_ratio:.2f}, ssh_total_attempts={ssh_total}",
                        f"ssh_failure_ratio >= {ssh_cfg.high_failure_ratio_threshold} (min_attempts={ssh_cfg.high_failure_ratio_min_attempts})",
                        f"SSH failure ratio reached {ssh_ratio:.0%} over {ssh_total} attempts from {entity}.",
                    )
                )
                counter += 1

            # --- Nginx Rules ---
            ng_req = int(row["nginx_total_requests"])
            ng_err_ratio = float(row["nginx_error_ratio"])
            ng_gw_err = int(row["nginx_gateway_error_count"])

            if ng_req >= ng_cfg.excessive_requests_threshold:
                sev = "HIGH" if ng_req >= ng_cfg.excessive_requests_threshold * 1.5 else "MEDIUM"
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "nginx_excessive_requests",
                        "nginx",
                        src_ip,
                        sev,
                        f"nginx_total_requests={ng_req}, nginx_error_ratio={ng_err_ratio:.2f}",
                        f"nginx_total_requests >= {ng_cfg.excessive_requests_threshold}",
                        f"High HTTP request volume ({ng_req} requests in window) from {entity}, suggesting automated scanning or traffic burst.",
                    )
                )
                counter += 1

            if (
                ng_req >= ng_cfg.elevated_error_min_requests
                and ng_err_ratio >= ng_cfg.elevated_error_ratio_threshold
            ):
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "nginx_elevated_errors",
                        "nginx",
                        src_ip,
                        "MEDIUM",
                        f"nginx_error_ratio={ng_err_ratio:.2f}, nginx_total_requests={ng_req}",
                        f"nginx_error_ratio >= {ng_cfg.elevated_error_ratio_threshold} (min_requests={ng_cfg.elevated_error_min_requests})",
                        f"Elevated HTTP error rate ({ng_err_ratio:.0%}) across {ng_req} requests from {entity}.",
                    )
                )
                counter += 1

            if ng_gw_err >= ng_cfg.gateway_error_count_threshold:
                sev = (
                    "CRITICAL" if ng_gw_err >= ng_cfg.gateway_error_count_threshold * 2 else "HIGH"
                )
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "nginx_gateway_failure",
                        "nginx",
                        src_ip,
                        sev,
                        f"nginx_gateway_error_count={ng_gw_err}, nginx_max_response_time={float(row['nginx_max_response_time']):.2f}s",
                        f"nginx_gateway_error_count >= {ng_cfg.gateway_error_count_threshold}",
                        f"Detected {ng_gw_err} Nginx gateway/upstream errors (502/503/504); upstream backend service may be down or timing out.",
                    )
                )
                counter += 1

            # --- System Rules ---
            sys_fail = int(row["system_service_failures"])
            sys_disk = int(row["system_disk_warnings"])
            sys_oom = int(row["system_oom_events"])

            if sys_fail >= sys_cfg.service_failure_threshold:
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "system_service_failure",
                        "system",
                        None,
                        "HIGH",
                        f"system_service_failures={sys_fail}",
                        f"system_service_failures >= {sys_cfg.service_failure_threshold}",
                        f"Detected {sys_fail} systemd/service failure events on {entity}.",
                    )
                )
                counter += 1

            if sys_disk >= sys_cfg.disk_warning_threshold:
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "system_disk_warning",
                        "system",
                        None,
                        "MEDIUM",
                        f"system_disk_warnings={sys_disk}",
                        f"system_disk_warnings >= {sys_cfg.disk_warning_threshold}",
                        f"Disk space warning logged on {entity}; log rotation or storage cleanup may be required.",
                    )
                )
                counter += 1

            if sys_oom >= sys_cfg.oom_event_threshold:
                incidents.append(
                    self._make_incident(
                        counter,
                        ws,
                        entity,
                        "system_oom_event",
                        "system",
                        None,
                        "CRITICAL",
                        f"system_oom_events={sys_oom}",
                        f"system_oom_events >= {sys_cfg.oom_event_threshold}",
                        f"Out-of-memory (OOM) killer event detected on {entity}; a process was terminated due to memory exhaustion.",
                    )
                )
                counter += 1

        return incidents

    def predict_window_flags(self, features_df: pd.DataFrame) -> np.ndarray:
        """Return binary 0/1 array aligned with ``features_df`` indicating rule triggers."""
        if features_df.empty:
            return np.array([], dtype=int)
        incidents = self.detect(features_df)
        flagged_keys = {(inc.window_start, inc.entity) for inc in incidents}
        flags = [
            1 if (str(row["window_start"]), str(row["entity"])) in flagged_keys else 0
            for _, row in features_df.iterrows()
        ]
        return np.array(flags, dtype=int)

    @staticmethod
    def _make_incident(
        counter: int,
        window_start: str,
        entity: str,
        incident_type: str,
        service: str,
        source_ip: str | None,
        severity: str,
        evidence: str,
        rule: str,
        explanation: str,
    ) -> Incident:
        return Incident(
            incident_id=f"INC-{counter:04d}",
            timestamp=window_start,
            incident_type=incident_type,
            affected_service=service,
            source_ip=source_ip,
            severity=severity,
            supporting_evidence=evidence,
            triggered_rule=rule,
            explanation=explanation,
            recommendations=get_recommendations(incident_type),
            detection_source="RULE",
            risk_score=_severity_base_score(severity),
            window_start=window_start,
            entity=entity,
        )
