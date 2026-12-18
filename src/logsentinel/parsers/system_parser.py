"""Linux system log (syslog / systemd / kernel) parser."""

from __future__ import annotations

import re
from typing import Any

from logsentinel.utils.validators import normalize_timestamp

_SYS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.\-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)


def _classify_system_message(msg: str) -> tuple[str, str]:
    lower = msg.lower()
    if "out of memory" in lower or "killed process" in lower or "oom-killer" in lower:
        return "oom_event", "CRITICAL"
    if "low disk space" in lower or "no space left" in lower or "disk" in lower and "full" in lower:
        return "disk_warning", "WARNING"
    if (
        "failed to start" in lower
        or "status=1/failure" in lower
        or "main process exited" in lower
        or "segfault" in lower
    ):
        return "service_failure", "ERROR"
    if "permission denied" in lower or "authentication failure" in lower:
        return "permission_error", "WARNING"
    if "too many open files" in lower or "high load" in lower or "full" in lower:
        return "resource_warning", "WARNING"
    if lower.startswith("started "):
        return "service_start", "INFO"
    if lower.startswith("stopped "):
        return "service_stop", "INFO"
    return "system_info", "INFO"


def parse_system_line(
    line: str, default_year: int = 2026
) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a single syslog/systemd/kernel log line."""
    text = line.strip()
    m = _SYS_RE.match(text)
    if not m:
        return None, "malformed_syslog_line"

    ts = normalize_timestamp(m.group("ts"), default_year=default_year)
    if ts is None:
        return None, "invalid_timestamp"

    msg = m.group("msg").strip()
    event_type, severity = _classify_system_message(msg)
    pid = int(m.group("pid")) if m.group("pid") else None

    return (
        {
            "timestamp": ts,
            "hostname": m.group("host"),
            "service": "system",
            "pid": pid,
            "source_ip": None,
            "username": None,
            "auth_method": None,
            "event_type": event_type,
            "http_method": None,
            "http_status": None,
            "request_path": None,
            "response_time": None,
            "severity": severity,
            "raw_message": text,
        },
        None,
    )
