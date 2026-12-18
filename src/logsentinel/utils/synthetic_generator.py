"""Configurable synthetic Linux log generator for SSH, Nginx, and system logs.

Assumptions & Design Notes:
- Uses RFC 5737 documentation IPv4 ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  and RFC 3849 documentation IPv6 range (2001:db8::/32).
- Normal and abnormal traffic share overlapping IP pools (e.g., simulated NAT/VPN gateways)
  so that ML models and rules cannot trivially memorize a small set of "bad" IP addresses.
- Ground-truth labels are written to a separate ``labels.csv`` file and are NEVER embedded
  into raw log lines or ML feature vectors.
"""

from __future__ import annotations

import csv
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

NORMAL_USERS = ["alice", "bob", "charlie", "deploy", "devops", "sre", "monitor", "backup"]
PROBING_USERS = ["test", "guest", "oracle", "postgres", "mysql", "ftpuser", "git", "hadoop", "pi"]
TARGET_USERS = ["root", "admin", "ubuntu", "ec2-user", "support"]
HTTP_NORMAL_PATHS = [
    "/",
    "/index.html",
    "/api/v1/health",
    "/api/v1/users",
    "/api/v1/orders",
    "/static/app.css",
    "/static/app.js",
    "/login",
]
HTTP_PROBE_PATHS = [
    "/wp-login.php",
    "/.env",
    "/admin",
    "/phpmyadmin",
    "/api/v1/admin/export",
    "/.git/config",
]


@dataclass
class GeneratedDatasetSummary:
    output_dir: Path
    ssh_events: int
    nginx_events: int
    system_events: int
    total_events: int
    anomalous_events: int
    seed: int
    files: dict[str, Path]


def _build_ip_pools() -> tuple[list[str], list[str], list[str]]:
    """Build diverse RFC 5737 / RFC 3849 IPv4 and IPv6 pools with overlap."""
    normal_ips = (
        [f"192.0.2.{i}" for i in range(10, 45)]
        + [f"198.51.100.{i}" for i in range(10, 35)]
        + [f"2001:db8:1::{i:x}" for i in range(10, 26)]
    )
    shared_ips = (
        [f"198.51.100.{i}" for i in range(50, 70)]
        + [f"203.0.113.{i}" for i in range(10, 25)]
        + [f"2001:db8:2::{i:x}" for i in range(10, 20)]
    )
    attack_ips = (
        [f"203.0.113.{i}" for i in range(50, 110)]
        + [f"192.0.2.{i}" for i in range(100, 140)]
        + [f"2001:db8:dead::{i:x}" for i in range(1, 20)]
    )
    return normal_ips, shared_ips, attack_ips


def _fmt_syslog_ts(dt: datetime) -> str:
    day = f"{dt.day:2d}"
    return f"{dt.strftime('%b')} {day} {dt.strftime('%H:%M:%S')}"


def _fmt_nginx_access_ts(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _fmt_nginx_error_ts(dt: datetime) -> str:
    return dt.strftime("%Y/%m/%d %H:%M:%S")


def generate_synthetic_logs(
    output_dir: str | Path,
    total_events: int = 2000,
    seed: int = 42,
    hostname: str = "prod-web-01",
    start_time: datetime | None = None,
    anomaly_ratio: float = 0.14,
) -> GeneratedDatasetSummary:
    """Generate realistic SSH, Nginx, and system logs with separate ground-truth labels.

    Args:
        output_dir: Directory to write ``auth.log``, ``nginx.log``, ``syslog.log``, ``labels.csv``.
        total_events: Approximate total number of log events across all three sources.
        seed: Fixed random seed for reproducibility.
        hostname: Hostname to embed in syslog/auth lines.
        start_time: Starting UTC timestamp (defaults to ``2026-12-18 08:00:00``).
        anomaly_ratio: Target fraction of anomalous events (0.05 to 0.40).

    Returns:
        GeneratedDatasetSummary with counts and created file paths.
    """
    if total_events < 30:
        raise ValueError("total_events must be at least 30")
    if not (0.0 <= anomaly_ratio <= 0.6):
        raise ValueError("anomaly_ratio must be between 0.0 and 0.6")

    rng = random.Random(seed)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    base_ts = start_time or datetime(2026, 12, 18, 8, 0, 0)
    normal_ips, shared_ips, attack_ips = _build_ip_pools()

    # Split total_events across SSH (~45%), Nginx (~40%), System (~15%)
    n_ssh = max(10, int(total_events * 0.45))
    n_nginx = max(10, int(total_events * 0.40))
    n_system = max(10, total_events - n_ssh - n_nginx)

    ssh_records: list[tuple[datetime, str, dict[str, Any]]] = []
    nginx_records: list[tuple[datetime, str, dict[str, Any]]] = []
    system_records: list[tuple[datetime, str, dict[str, Any]]] = []

    # --- 1. SSH EVENTS ---
    n_ssh_anom = int(n_ssh * anomaly_ratio)
    n_ssh_norm = n_ssh - n_ssh_anom

    for _ in range(n_ssh_norm):
        ts = base_ts + timedelta(seconds=rng.randint(0, 6 * 3600))
        ip = rng.choice(normal_ips + shared_ips)
        user = rng.choice(NORMAL_USERS)
        pid = rng.randint(1000, 39999)
        port = rng.randint(32768, 65000)
        roll = rng.random()
        if roll < 0.72:
            line = (
                f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:demoKey"
            )
        elif roll < 0.96:
            line = (
                f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                f"Accepted password for {user} from {ip} port {port} ssh2"
            )
        else:
            # Occasional legitimate typo failure
            line = (
                f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                f"Failed password for {user} from {ip} port {port} ssh2"
            )
        ssh_records.append(
            (
                ts,
                line,
                {
                    "timestamp": ts.isoformat(),
                    "service": "ssh",
                    "source_ip": ip,
                    "is_anomalous": 0,
                    "scenario": "normal",
                },
            )
        )

    # Anomalous SSH bursts (brute-force, password spray, invalid user probe, mixed)
    ssh_anom_remaining = n_ssh_anom
    while ssh_anom_remaining > 0:
        burst_start = base_ts + timedelta(seconds=rng.randint(60, 5 * 3600 + 1800))
        attacker_ip = rng.choice(attack_ips + shared_ips[:10])
        scenario = rng.choice(
            ["ssh_brute_force", "ssh_password_spray", "ssh_user_probe", "ssh_mixed_compromise"]
        )
        burst_size = min(ssh_anom_remaining, rng.randint(8, 22))
        ssh_anom_remaining -= burst_size

        for i in range(burst_size):
            ts = burst_start + timedelta(seconds=i * rng.randint(2, 10))
            pid = rng.randint(1000, 39999)
            port = rng.randint(32768, 65000)
            if scenario == "ssh_brute_force":
                user = rng.choice(TARGET_USERS[:2])
                line = (
                    f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                    f"Failed password for {user} from {attacker_ip} port {port} ssh2"
                )
            elif scenario == "ssh_password_spray":
                user = (NORMAL_USERS + TARGET_USERS)[i % (len(NORMAL_USERS) + len(TARGET_USERS))]
                line = (
                    f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                    f"Failed password for {user} from {attacker_ip} port {port} ssh2"
                )
            elif scenario == "ssh_user_probe":
                user = rng.choice(PROBING_USERS)
                line = (
                    f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                    f"Invalid user {user} from {attacker_ip} port {port}"
                )
            else:
                user = rng.choice(TARGET_USERS)
                if i == burst_size - 1:
                    line = (
                        f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                        f"Accepted password for {user} from {attacker_ip} port {port} ssh2"
                    )
                else:
                    line = (
                        f"{_fmt_syslog_ts(ts)} {hostname} sshd[{pid}]: "
                        f"Failed password for {user} from {attacker_ip} port {port} ssh2"
                    )
            ssh_records.append(
                (
                    ts,
                    line,
                    {
                        "timestamp": ts.isoformat(),
                        "service": "ssh",
                        "source_ip": attacker_ip,
                        "is_anomalous": 1,
                        "scenario": scenario,
                    },
                )
            )

    # --- 2. NGINX EVENTS ---
    n_nginx_anom = int(n_nginx * anomaly_ratio)
    n_nginx_norm = n_nginx - n_nginx_anom

    for _ in range(n_nginx_norm):
        ts = base_ts + timedelta(seconds=rng.randint(0, 6 * 3600))
        ip = rng.choice(normal_ips + shared_ips)
        method = rng.choices(["GET", "POST", "HEAD"], weights=[0.82, 0.14, 0.04])[0]
        path = rng.choice(HTTP_NORMAL_PATHS)
        status = rng.choices([200, 301, 404, 403], weights=[0.86, 0.06, 0.06, 0.02])[0]
        bytes_sent = rng.randint(250, 18500)
        rt = round(rng.uniform(0.015, 0.480), 3)
        line = (
            f'{ip} - - [{_fmt_nginx_access_ts(ts)}] "{method} {path} HTTP/1.1" '
            f'{status} {bytes_sent} "-" "Mozilla/5.0" rt={rt}'
        )
        nginx_records.append(
            (
                ts,
                line,
                {
                    "timestamp": ts.isoformat(),
                    "service": "nginx",
                    "source_ip": ip,
                    "is_anomalous": 0,
                    "scenario": "normal",
                },
            )
        )

    nginx_anom_remaining = n_nginx_anom
    while nginx_anom_remaining > 0:
        burst_start = base_ts + timedelta(seconds=rng.randint(120, 5 * 3600 + 1800))
        scenario = rng.choice(["nginx_request_burst", "nginx_gateway_failure", "nginx_500_spike"])
        if scenario == "nginx_request_burst":
            burst_size = min(nginx_anom_remaining, rng.randint(35, 75))
            attacker_ip = rng.choice(attack_ips + shared_ips[:8])
        else:
            burst_size = min(nginx_anom_remaining, rng.randint(6, 15))
            attacker_ip = rng.choice(normal_ips + shared_ips)
        nginx_anom_remaining -= burst_size

        for i in range(burst_size):
            ts = burst_start + timedelta(seconds=i * rng.randint(1, 3))
            if scenario == "nginx_request_burst":
                path = rng.choice(HTTP_PROBE_PATHS + HTTP_NORMAL_PATHS[:2])
                status = rng.choices([404, 403, 429, 200], weights=[0.45, 0.25, 0.20, 0.10])[0]
                rt = round(rng.uniform(0.01, 0.25), 3)
                line = (
                    f'{attacker_ip} - - [{_fmt_nginx_access_ts(ts)}] "GET {path} HTTP/1.1" '
                    f'{status} {rng.randint(150, 900)} "-" "python-requests/2.31.0" rt={rt}'
                )
            elif scenario == "nginx_gateway_failure":
                if i % 3 == 0:
                    # Paired Nginx error log line
                    cid = rng.randint(100, 9999)
                    line = (
                        f"{_fmt_nginx_error_ts(ts)} [error] 1421#1421: *{cid} "
                        f"connect() failed (111: Connection refused) while connecting to upstream, "
                        f"client: {attacker_ip}, server: api.internal.example, "
                        f'request: "GET /api/v1/orders HTTP/1.1", '
                        f'upstream: "http://127.0.0.1:8000/api/v1/orders", host: "api.internal.example"'
                    )
                else:
                    status = rng.choice([502, 503, 504])
                    rt = round(rng.uniform(2.8, 10.2), 3)
                    line = (
                        f'{attacker_ip} - - [{_fmt_nginx_access_ts(ts)}] "GET /api/v1/orders HTTP/1.1" '
                        f'{status} 552 "-" "Mozilla/5.0" rt={rt}'
                    )
            else:
                rt = round(rng.uniform(1.2, 4.8), 3)
                line = (
                    f'{attacker_ip} - - [{_fmt_nginx_access_ts(ts)}] "POST /api/v1/checkout HTTP/1.1" '
                    f'500 412 "-" "Mozilla/5.0" rt={rt}'
                )
            nginx_records.append(
                (
                    ts,
                    line,
                    {
                        "timestamp": ts.isoformat(),
                        "service": "nginx",
                        "source_ip": attacker_ip,
                        "is_anomalous": 1,
                        "scenario": scenario,
                    },
                )
            )

    # --- 3. SYSTEM EVENTS ---
    n_sys_anom = max(2, int(n_system * anomaly_ratio))
    n_sys_norm = n_system - n_sys_anom

    normal_sys_msgs = [
        ("systemd", "Started Daily apt download activities."),
        ("systemd", "Stopped Daily apt download activities."),
        ("systemd", "Started Logrotate service."),
        ("cron", "(root) CMD (/usr/local/bin/healthcheck.sh)"),
        ("sshd", "Server listening on 0.0.0.0 port 22."),
    ]
    for _ in range(n_sys_norm):
        ts = base_ts + timedelta(seconds=rng.randint(0, 6 * 3600))
        proc, msg = rng.choice(normal_sys_msgs)
        pid = rng.randint(1, 9999)
        line = f"{_fmt_syslog_ts(ts)} {hostname} {proc}[{pid}]: {msg}"
        system_records.append(
            (
                ts,
                line,
                {
                    "timestamp": ts.isoformat(),
                    "service": "system",
                    "source_ip": "",
                    "is_anomalous": 0,
                    "scenario": "normal",
                },
            )
        )

    anom_sys_templates = [
        (
            "system_service_failure",
            "systemd",
            "app-backend.service: Main process exited, code=exited, status=1/FAILURE",
        ),
        ("system_service_failure", "systemd", "Failed to start App Backend Service."),
        ("system_oom", "kernel", "Out of memory: Killed process 4812 (python3) total-vm:4192000kB"),
        (
            "system_disk_warning",
            "node_exporter",
            "Low disk space on /var/log: 93% used (threshold 85%)",
        ),
        (
            "system_permission_error",
            "app-backend",
            "Permission denied opening /etc/app/secret.key",
        ),
    ]
    for i in range(n_sys_anom):
        ts = base_ts + timedelta(seconds=rng.randint(300, 5 * 3600 + 2400))
        scenario, proc, msg = anom_sys_templates[i % len(anom_sys_templates)]
        pid = rng.randint(100, 9999)
        line = f"{_fmt_syslog_ts(ts)} {hostname} {proc}[{pid}]: {msg}"
        system_records.append(
            (
                ts,
                line,
                {
                    "timestamp": ts.isoformat(),
                    "service": "system",
                    "source_ip": "",
                    "is_anomalous": 1,
                    "scenario": scenario,
                },
            )
        )

    # Sort chronologically before writing
    ssh_records.sort(key=lambda x: x[0])
    nginx_records.sort(key=lambda x: x[0])
    system_records.sort(key=lambda x: x[0])

    auth_path = out / "auth.log"
    nginx_path = out / "nginx.log"
    syslog_path = out / "syslog.log"
    labels_path = out / "labels.csv"

    auth_path.write_text("\n".join(r[1] for r in ssh_records) + "\n", encoding="utf-8")
    nginx_path.write_text("\n".join(r[1] for r in nginx_records) + "\n", encoding="utf-8")
    syslog_path.write_text("\n".join(r[1] for r in system_records) + "\n", encoding="utf-8")

    all_labels = [r[2] for r in (ssh_records + nginx_records + system_records)]
    all_labels.sort(key=lambda d: d["timestamp"])

    with labels_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "event_id",
                "timestamp",
                "service",
                "source_ip",
                "is_anomalous",
                "scenario",
            ],
        )
        writer.writeheader()
        for idx, row in enumerate(all_labels, start=1):
            writer.writerow({"event_id": idx, **row})

    anomalous_count = sum(1 for r in all_labels if r["is_anomalous"] == 1)
    return GeneratedDatasetSummary(
        output_dir=out,
        ssh_events=len(ssh_records),
        nginx_events=len(nginx_records),
        system_events=len(system_records),
        total_events=len(all_labels),
        anomalous_events=anomalous_count,
        seed=seed,
        files={
            "auth": auth_path,
            "nginx": nginx_path,
            "syslog": syslog_path,
            "labels": labels_path,
        },
    )
