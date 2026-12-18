"""Input validation, IPv4/IPv6 validation, and timestamp normalization utilities."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_LOG_EXTENSIONS = {".log", ".txt", ".csv"}
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB


def is_valid_ip(ip_str: str | None) -> bool:
    """Return True if ``ip_str`` is a valid IPv4 or IPv6 address."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    candidate = ip_str.strip()
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def normalize_ip(ip_str: str | None) -> str | None:
    """Normalize a valid IPv4/IPv6 address to canonical string form, or return None."""
    if not ip_str or not isinstance(ip_str, str):
        return None
    candidate = ip_str.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def normalize_timestamp(ts_str: str, default_year: int = 2026) -> datetime | None:
    """Parse common Linux syslog, ISO-8601, and Nginx timestamps into UTC-naive datetime.

    Supports:
    - ISO-8601: ``2026-12-18T10:15:30Z`` or ``2026-12-18 10:15:30``
    - Syslog: ``Dec 18 10:15:30`` (uses ``default_year``)
    - Nginx access: ``18/Dec/2026:10:15:30 +0000``
    - Nginx error: ``2026/12/18 10:15:30``
    """
    if not ts_str or not isinstance(ts_str, str):
        return None
    text = ts_str.strip()
    if not text:
        return None

    # 1. ISO-8601 variants
    try:
        iso_candidate = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    # 2. Nginx access log: 18/Dec/2026:10:15:30 +0000
    for fmt in (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except ValueError:
            continue

    # 3. Traditional syslog without year: Dec 18 10:15:30 (or double space for single-digit day)
    cleaned = " ".join(text.split())
    try:
        dt = datetime.strptime(f"{default_year} {cleaned}", "%Y %b %d %H:%M:%S")
        return dt
    except ValueError:
        return None


def sanitize_upload_path(file_path: str | Path, max_bytes: int = MAX_UPLOAD_BYTES) -> Path:
    """Validate an uploaded log file path for existence, extension, and size."""
    path = Path(file_path).resolve()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Log file does not exist: {path}")
    if path.suffix.lower() not in ALLOWED_LOG_EXTENSIONS:
        raise ValueError(
            f"Unsupported file extension '{path.suffix}'. Allowed: {sorted(ALLOWED_LOG_EXTENSIONS)}"
        )
    if path.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB")
    return path
