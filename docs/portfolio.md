# Portfolio & Career Preparation — LogSentinel AI

## 1. Professional Project Summary

**LogSentinel AI** is an open-source Linux log analysis and security incident detection platform built with Python, Scikit-learn, Plotly, and Gradio. It parses SSH authentication logs, Nginx access/error logs, and system logs (`syslog`/`systemd`/`kernel`), extracts leakage-free behavioral features across 5-minute windows, combines YAML-configurable detection rules with an unsupervised Isolation Forest model, and outputs evidence-backed incident reports alongside advisory Linux troubleshooting commands.

## 2. Three ATS-Friendly CV Bullet Points

- Engineered **LogSentinel AI**, a modular Python security monitoring pipeline parsing SSH, Nginx, and Linux system logs with IPv4/IPv6 validation, duplicate filtering, and 19 leakage-free behavioral features across 5-minute windows.
- Implemented a hybrid detection engine combining YAML-configured security rules and Scikit-learn **Isolation Forest** anomaly scoring (`0.9482` PR-AUC on synthetic evaluation data), exporting XSS-escaped HTML, JSON, and CSV incident reports with advisory Linux CLI remediation steps (`journalctl`, `ss`, `lastb`, `nginx -t`, `free -h`).
- Built an interactive 7-tab **Gradio** dashboard, a `python -m logsentinel` CLI, a reproducible Google Colab notebook, and a **GitHub Actions** CI pipeline running `ruff` and `pytest` (17 tests, 86% coverage).

## 3. GitHub Repository Description

> Intelligent Linux log analysis and security incident detection combining YAML rules, Isolation Forest anomaly detection, advisory CLI troubleshooting, and a Gradio dashboard.

## 4. Relevant Technical Skills

Linux System Administration, Log Analysis (`auth.log`, Nginx, `syslog`), Cybersecurity & SOC Operations, Python 3.11, Pandas, NumPy, Scikit-learn (Isolation Forest), Regular Expressions, Plotly, Gradio, Pytest, Ruff, Git & GitHub Actions.

## 5. LinkedIn Project Description

I built **LogSentinel AI**, an end-to-end Linux log analysis and security monitoring tool designed to bridge deterministic SOC rules with unsupervised machine learning. It ingests SSH, Nginx, and system logs, validates IPv4/IPv6 addresses and timestamps, computes time-windowed behavioral features without IP or label leakage, and flags brute-force attempts, password spraying, Nginx 502 upstream failures, and OOM events—complete with advisory Linux troubleshooting commands and a dark-themed Gradio dashboard.

## 6. 60-Second Interview Explanation

> "LogSentinel AI is a Linux log analysis and incident detection tool I built to practice how SOC monitoring and SRE troubleshooting work together. It parses SSH, Nginx, and syslog files, validates IPs and timestamps without silently dropping malformed lines, and aggregates events into 5-minute behavioral windows. On top of those windows, I run two layers: first, a YAML-configurable rule engine for known patterns like SSH brute-force, password spraying, or Nginx 502 gateway spikes; second, an unsupervised Isolation Forest model trained without raw IPs or labels so it can surface statistical outliers. Both feed into a transparent risk score and an incident report with advisory Linux commands like `journalctl`, `ss`, and `nginx -t` so an admin can verify and resolve the issue safely."

## 7. Technical Interview Questions & Answers

1. **Why didn't you include raw IP addresses as features in Isolation Forest?**
   - Including raw IPs causes the model to memorize specific attacker IPs from synthetic data (data leakage). Instead, I aggregated behavioral metrics per `(window_start, entity)`—such as failure ratio, unique usernames, and 5-minute peak failures—and used overlapping IP pools in the synthetic generator.
2. **Why did Isolation Forest have a high false-positive rate (46.28%) despite a 0.9482 PR-AUC?**
   - `PR-AUC` measures ranking quality across all thresholds (`0.9482` shows strong separation), whereas the binary `is_anomaly` flag used a fixed `contamination=0.12` on a dataset with ~3.15% anomalous windows, forcing the model to flag many normal 1-event windows. Tuning `contamination` or thresholding `anomaly_score` directly addresses this tradeoff.
3. **Why are troubleshooting commands advisory instead of auto-blocking IPs?**
   - Automated IP blocking or firewall edits risk locking out legitimate administrators or NAT gateways on false positives. Keeping remediation advisory follows safe operational practice.

## 8. Architecture, Challenges, Results & Limitations

- **Architecture**: `Parsers -> Time-Window Features -> Rule Engine + Isolation Forest -> Hybrid Risk Scorer -> CLI / Reports / Gradio UI`.
- **Challenge**: Auto-detecting Nginx vs. syslog lines when Nginx access logs vary in formatting; resolved with explicit regex/HTTP-token matching verified by unit tests.
- **Actual Testing Results**: `17 passed` in `pytest`, `86%` total coverage, `ruff check .` and `ruff format --check .` passing.
- **Limitations**: Synthetic dataset evaluation does not establish real-world accuracy; batch file processing rather than live `journald` streaming; uncalibrated ML anomaly scores.
- **Future Improvements**: Live `systemd-journald` tailing, threshold calibration per service, and multi-host correlation.
