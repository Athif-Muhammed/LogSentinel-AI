"""SSH authentication log parser (OpenSSH / auth.log format)."""

from __future__ import annotations

import re
from typing import Any

from logsentinel.utils.validators import normalize_ip, normalize_timestamp

# Example: Dec 18 08:01:02 prod-web-01 sshd[1234]: Accepted publickey for alice from 192.0.2.10 port 51234 ssh2
_SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+sshd(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.+)$"
)

_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)
_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)
_INVALID_USER_RE = re.compile(r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)")


def parse_ssh_line(line: str, default_year: int = 2026) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a single SSH auth.log line.

    Returns:
        ``(event_dict, None)`` on success, or ``(None, error_reason)`` on failure.
    """
    m = _SYSLOG_PREFIX.match(line.strip())
    if not m:
        return None, "malformed_ssh_prefix"

    ts = normalize_timestamp(m.group("ts"), default_year=default_year)
    if ts is None:
        return None, "invalid_timestamp"

    host = m.group("host")
    pid = int(m.group("pid")) if m.group("pid") else None
    msg = m.group("msg").strip()

    base = {
        "timestamp": ts,
        "hostname": host,
        "service": "ssh",
        "pid": pid,
        "source_ip": None,
        "username": None,
        "auth_method": None,
        "event_type": "ssh_other",
        "http_method": None,
        "http_status": None,
        "request_path": None,
        "response_time": None,
        "severity": "INFO",
        "raw_message": line.strip(),
    }

    if am := _ACCEPTED_RE.match(msg):
        ip = normalize_ip(am.group("ip"))
        if ip is None:
            return None, "invalid_ip"
        base.update(
            {
                "source_ip": ip,
                "username": am.group("user"),
                "auth_method": am.group("method"),
                "event_type": "ssh_auth_success",
                "severity": "INFO",
            }
        )
        return base, None

    if fm := _FAILED_RE.match(msg):
        ip = normalize_ip(fm.group("ip"))
        if ip is None:
            return None, "invalid_ip"
        is_invalid = "invalid user" in msg
        base.update(
            {
                "source_ip": ip,
                "username": fm.group("user"),
                "auth_method": fm.group("method"),
                "event_type": "ssh_invalid_user" if is_invalid else "ssh_auth_failure",
                "severity": "WARNING",
            }
        )
        return base, None

    if im := _INVALID_USER_RE.match(msg):
        ip = normalize_ip(im.group("ip"))
        if ip is None:
            return None, "invalid_ip"
        base.update(
            {
                "source_ip": ip,
                "username": im.group("user"),
                "auth_method": "unknown",
                "event_type": "ssh_invalid_user",
                "severity": "WARNING",
            }
        )
        return base, None

    # Generic sshd informational line (e.g. Server listening on ...)
    return base, None
