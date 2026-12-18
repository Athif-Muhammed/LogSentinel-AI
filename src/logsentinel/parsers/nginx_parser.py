"""Nginx access and error log parser."""

from __future__ import annotations

import re
from typing import Any

from logsentinel.utils.validators import normalize_ip, normalize_timestamp

_ACCESS_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\d+|-)"
    r"(?:.*?\brt=(?P<rt>\d+(?:\.\d+)?))?"
)

_ERROR_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+"
    r"(?P<pid>\d+)#\d+:\s+(?P<msg>.+)$"
)
_CLIENT_IP_RE = re.compile(r"client:\s+(?P<ip>[^,\s]+)")
_REQ_RE = re.compile(r'request:\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)')


def _status_severity(status: int) -> str:
    if status >= 500:
        return "ERROR"
    if status >= 400:
        return "WARNING"
    return "INFO"


def parse_nginx_line(
    line: str, default_year: int = 2026
) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a single Nginx access or error log line."""
    text = line.strip()

    if am := _ACCESS_RE.match(text):
        ip = normalize_ip(am.group("ip"))
        if ip is None:
            return None, "invalid_ip"
        ts = normalize_timestamp(am.group("ts"), default_year=default_year)
        if ts is None:
            return None, "invalid_timestamp"
        status = int(am.group("status"))
        rt = float(am.group("rt")) if am.group("rt") is not None else None
        event_type = "nginx_gateway_error" if status in {502, 503, 504} else "nginx_access"
        return (
            {
                "timestamp": ts,
                "hostname": "nginx",
                "service": "nginx",
                "pid": None,
                "source_ip": ip,
                "username": None,
                "auth_method": None,
                "event_type": event_type,
                "http_method": am.group("method"),
                "http_status": status,
                "request_path": am.group("path"),
                "response_time": rt,
                "severity": _status_severity(status),
                "raw_message": text,
            },
            None,
        )

    if em := _ERROR_RE.match(text):
        ts = normalize_timestamp(em.group("ts"), default_year=default_year)
        if ts is None:
            return None, "invalid_timestamp"
        msg = em.group("msg")
        client_ip = None
        if cm := _CLIENT_IP_RE.search(msg):
            client_ip = normalize_ip(cm.group("ip"))
            if client_ip is None:
                return None, "invalid_ip"
        method, path = None, None
        if rm := _REQ_RE.search(msg):
            method = rm.group("method")
            path = rm.group("path")
        level = em.group("level").upper()
        sev = "CRITICAL" if level in {"CRIT", "ALERT", "EMERG"} else "ERROR"
        event_type = (
            "nginx_upstream_error"
            if ("upstream" in msg.lower() or "connection refused" in msg.lower())
            else "nginx_error"
        )
        return (
            {
                "timestamp": ts,
                "hostname": "nginx",
                "service": "nginx",
                "pid": int(em.group("pid")),
                "source_ip": client_ip,
                "username": None,
                "auth_method": None,
                "event_type": event_type,
                "http_method": method,
                "http_status": 502 if event_type == "nginx_upstream_error" else None,
                "request_path": path,
                "response_time": None,
                "severity": sev,
                "raw_message": text,
            },
            None,
        )

    return None, "malformed_nginx_line"
