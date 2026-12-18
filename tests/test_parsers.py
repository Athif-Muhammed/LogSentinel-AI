"""Tests for SSH, Nginx, and system log parsers and validation."""

from __future__ import annotations

import pytest

from logsentinel.parsers.unified import parse_log_file, parse_log_lines
from logsentinel.utils.validators import is_valid_ip, normalize_ip, normalize_timestamp


def test_ip_and_timestamp_validators():
    assert is_valid_ip("192.0.2.10")
    assert is_valid_ip("2001:db8:1::10")
    assert not is_valid_ip("999.999.999.999")
    assert not is_valid_ip("")
    assert normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"

    assert normalize_timestamp("2026-12-18T10:15:30Z") is not None
    assert normalize_timestamp("18/Dec/2026:10:15:30 +0000") is not None
    assert normalize_timestamp("2026/12/18 10:15:30") is not None
    assert normalize_timestamp("Dec 18 10:15:30") is not None
    assert normalize_timestamp("not-a-timestamp") is None


def test_parse_valid_ssh_ipv4_and_ipv6():
    lines = [
        "Dec 18 08:01:02 prod-web-01 sshd[101]: Accepted publickey for alice from 192.0.2.10 port 51234 ssh2",
        "Dec 18 08:02:05 prod-web-01 sshd[102]: Failed password for root from 2001:db8:dead::1 port 41234 ssh2",
        "Dec 18 08:03:00 prod-web-01 sshd[103]: Invalid user oracle from 203.0.113.50 port 33211",
    ]
    df, stats = parse_log_lines(lines, log_type="ssh")
    assert stats.parsed_lines == 3
    assert stats.success_rate == 100.0
    assert list(df["event_type"]) == ["ssh_auth_success", "ssh_auth_failure", "ssh_invalid_user"]
    assert df.loc[1, "source_ip"] == "2001:db8:dead::1"


def test_parse_valid_nginx_access_and_error():
    lines = [
        '192.0.2.20 - - [18/Dec/2026:08:10:00 +0000] "GET /api/v1/health HTTP/1.1" 200 512 "-" "Mozilla/5.0" rt=0.045',
        '198.51.100.12 - - [18/Dec/2026:08:10:05 +0000] "GET /api/v1/orders HTTP/1.1" 502 552 "-" "Mozilla/5.0" rt=4.120',
        '2026/12/18 08:10:06 [error] 1421#1421: *42 connect() failed (111: Connection refused) while connecting to upstream, client: 198.51.100.12, server: api.internal.example, request: "GET /api/v1/orders HTTP/1.1", upstream: "http://127.0.0.1:8000/api/v1/orders"',
    ]
    df, stats = parse_log_lines(lines, log_type="nginx")
    assert stats.parsed_lines == 3
    assert df.loc[0, "http_status"] == 200
    assert df.loc[1, "event_type"] == "nginx_gateway_error"
    assert df.loc[2, "event_type"] == "nginx_upstream_error"
    assert df.loc[2, "source_ip"] == "198.51.100.12"


def test_parse_valid_system_logs():
    lines = [
        "Dec 18 08:05:00 prod-web-01 systemd[1]: Started Logrotate service.",
        "Dec 18 08:06:00 prod-web-01 systemd[1]: app-backend.service: Main process exited, code=exited, status=1/FAILURE",
        "Dec 18 08:07:00 prod-web-01 kernel: Out of memory: Killed process 4812 (python3)",
        "Dec 18 08:08:00 prod-web-01 node_exporter[900]: Low disk space on /var/log: 93% used",
    ]
    df, stats = parse_log_lines(lines, log_type="system")
    assert stats.parsed_lines == 4
    assert list(df["event_type"]) == [
        "service_start",
        "service_failure",
        "oom_event",
        "disk_warning",
    ]
    assert df.loc[2, "severity"] == "CRITICAL"


def test_malformed_invalid_ip_duplicates_and_empty():
    lines = [
        "Dec 18 08:01:02 prod-web-01 sshd[101]: Accepted publickey for alice from 192.0.2.10 port 51234 ssh2",
        "Dec 18 08:01:02 prod-web-01 sshd[101]: Accepted publickey for alice from 192.0.2.10 port 51234 ssh2",
        "Dec 18 08:02:00 prod-web-01 sshd[102]: Failed password for root from 999.999.1.1 port 2222 ssh2",
        "completely malformed garbage line without timestamp",
    ]
    df, stats = parse_log_lines(lines, log_type="auto", deduplicate=True)
    assert stats.total_lines == 4
    assert stats.duplicate_lines == 1
    assert stats.invalid_ip_lines == 1
    assert stats.malformed_lines == 1
    assert stats.parsed_lines == 1
    assert len(stats.sample_errors) == 2

    empty_df, empty_stats = parse_log_lines([], log_type="auto")
    assert empty_df.empty
    assert empty_stats.total_lines == 0


def test_parse_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        parse_log_file(tmp_path / "missing.log")
