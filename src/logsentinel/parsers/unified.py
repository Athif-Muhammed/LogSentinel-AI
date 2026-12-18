"""Unified log parsing entrypoints with auto-detection, validation, and deduplication."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import pandas as pd

from .base import STANDARD_COLUMNS, ParsingStats
from .nginx_parser import parse_nginx_line
from .ssh_parser import parse_ssh_line
from .system_parser import parse_system_line


def detect_line_type(line: str) -> str:
    """Heuristically classify a raw log line as ``ssh``, ``nginx``, or ``system``."""
    stripped = line.strip()
    if not stripped:
        return "empty"
    if "sshd" in stripped and (
        "Accepted " in stripped or "Failed " in stripped or "Invalid user " in stripped
    ):
        return "ssh"
    if " HTTP/" in stripped or (
        "[" in stripped
        and "] " in stripped
        and ("upstream:" in stripped or "client:" in stripped or "[error]" in stripped)
    ):
        return "nginx"
    if "sshd" in stripped:
        return "ssh"
    return "system"


def parse_log_lines(
    lines: Iterable[str],
    log_type: str = "auto",
    default_year: int = 2026,
    deduplicate: bool = True,
) -> tuple[pd.DataFrame, ParsingStats]:
    """Parse an iterable of raw log lines into a normalized, chronologically sorted DataFrame."""
    stats = ParsingStats()
    records: list[dict] = []
    seen_lines: set[str] = set()

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        stats.total_lines += 1

        if deduplicate and line in seen_lines:
            stats.duplicate_lines += 1
            continue
        seen_lines.add(line)

        kind = detect_line_type(line) if log_type == "auto" else log_type.lower()
        if kind == "ssh":
            event, err = parse_ssh_line(line, default_year=default_year)
        elif kind == "nginx":
            event, err = parse_nginx_line(line, default_year=default_year)
        elif kind == "system":
            event, err = parse_system_line(line, default_year=default_year)
        else:
            stats.unsupported_lines += 1
            stats.record_error(idx, f"unsupported_log_type:{kind}", line)
            continue

        if err is not None or event is None:
            if err == "invalid_ip":
                stats.invalid_ip_lines += 1
            elif err and err.startswith("unsupported"):
                stats.unsupported_lines += 1
            else:
                stats.malformed_lines += 1
            stats.record_error(idx, err or "unknown_parse_error", line)
            continue

        records.append(event)
        stats.parsed_lines += 1

    if not records:
        return pd.DataFrame(columns=STANDARD_COLUMNS), stats

    df = pd.DataFrame(records, columns=STANDARD_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    return df, stats


def parse_log_file(
    file_path: str | Path,
    log_type: str = "auto",
    default_year: int = 2026,
    deduplicate: bool = True,
) -> tuple[pd.DataFrame, ParsingStats]:
    """Read and parse a log file from disk."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return parse_log_lines(
            fh,
            log_type=log_type,
            default_year=default_year,
            deduplicate=deduplicate,
        )


def parse_log_directory(
    directory: str | Path,
    default_year: int = 2026,
    deduplicate: bool = True,
) -> tuple[pd.DataFrame, ParsingStats]:
    """Parse all ``.log`` files in a directory and combine them into one sorted DataFrame."""
    dir_path = Path(directory)
    if not dir_path.is_dir():
        raise NotADirectoryError(f"Not a directory: {dir_path}")

    all_lines: list[str] = []
    for log_file in sorted(dir_path.glob("*.log")):
        all_lines.extend(log_file.read_text(encoding="utf-8", errors="replace").splitlines())
    return parse_log_lines(
        all_lines,
        log_type="auto",
        default_year=default_year,
        deduplicate=deduplicate,
    )
