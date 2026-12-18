"""Base data structures and constants for LogSentinel AI log parsers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

STANDARD_COLUMNS = [
    "timestamp",
    "hostname",
    "service",
    "pid",
    "source_ip",
    "username",
    "auth_method",
    "event_type",
    "http_method",
    "http_status",
    "request_path",
    "response_time",
    "severity",
    "raw_message",
]


@dataclass
class ParsingStats:
    """Tracks parsing outcomes without silently discarding invalid log entries."""

    total_lines: int = 0
    parsed_lines: int = 0
    malformed_lines: int = 0
    invalid_ip_lines: int = 0
    duplicate_lines: int = 0
    unsupported_lines: int = 0
    sample_errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def success_rate(self) -> float:
        if self.total_lines == 0:
            return 0.0
        return round((self.parsed_lines / self.total_lines) * 100.0, 2)

    def record_error(self, line_number: int, reason: str, raw_line: str) -> None:
        if len(self.sample_errors) < 25:
            self.sample_errors.append(
                {
                    "line_number": line_number,
                    "reason": reason,
                    "raw_line": raw_line[:200],
                }
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "malformed_lines": self.malformed_lines,
            "invalid_ip_lines": self.invalid_ip_lines,
            "duplicate_lines": self.duplicate_lines,
            "unsupported_lines": self.unsupported_lines,
            "success_rate": self.success_rate,
            "sample_errors": self.sample_errors,
        }
