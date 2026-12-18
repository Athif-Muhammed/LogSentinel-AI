# LogSentinel AI

**Intelligent Linux Log Analysis and Security Incident Detection**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green)
![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Athif-Muhammed/LogSentinel-AI/blob/main/notebooks/LogSentinel_AI.ipynb)

> **Colab Quick Start:** Open `notebooks/LogSentinel_AI.ipynb` directly in Google Colab via [this link](https://colab.research.google.com/github/Athif-Muhammed/LogSentinel-AI/blob/main/notebooks/LogSentinel_AI.ipynb).

---

## Problem Statement

Linux servers generate high-volume, heterogeneous logs across SSH (`auth.log`), web proxies (`nginx`), and system daemons (`syslog`). During security probes or service outages (such as upstream `502 Bad Gateway` failures or OOM kills), administrators must correlate patterns quickly without relying on brittle scripts or black-box alerts.

**LogSentinel AI** unifies log parsing, behavioral feature engineering, configurable rule-based detection, unsupervised machine learning (**Isolation Forest**), and advisory Linux troubleshooting in a free, CPU-only Python toolkit.

## Features

- **Configurable Synthetic Log Generator**: Produces reproducible SSH, Nginx (access & error), and system logs using RFC 5737 / RFC 3849 documentation IPs with separate ground-truth `labels.csv`.
- **Robust Modular Parsers**: Validates IPv4/IPv6, normalizes timestamps, deduplicates lines, and tracks malformed/invalid-IP entries without silently dropping errors.
- **Leakage-Free Feature Engineering**: Aggregates 19 behavioral features across 5-minute windows without raw IPs or labels.
- **YAML-Driven Rule Engine**: Detects SSH brute-force, password spraying, username probing, HTTP bursts, Nginx gateway failures, service crashes, disk warnings, and OOM events (`configs/detection.yaml`).
- **Isolation Forest Anomaly Detection**: Unsupervised Scikit-learn pipeline with Joblib persistence and full evaluation metrics (`Precision`, `Recall`, `F1`, `FPR`, `FNR`, `PR-AUC`, Confusion Matrix).
- **Hybrid Risk Scoring & Safe Reporting**: Combines rule and ML signals into a transparent `0-100` risk index and exports CSV, JSON, and XSS-escaped HTML reports.
- **Advisory Linux Troubleshooting**: Suggests safe, manual commands (`journalctl`, `systemctl`, `ss`, `lastb`, `nginx -t`, `free -h`, `df -h`)—never auto-blocking IPs or modifying host firewalls.
- **7-Tab Gradio Dashboard & Linux CLI**: Works locally and in Google Colab (`share=False` by default).

## Architecture

```mermaid
flowchart LR
    A["Raw Logs (SSH, Nginx, Syslog)"] --> B["Modular Parsers & Validators"]
    B --> C["Normalized Events + Parsing Stats"]
    C --> D["5-Min Feature Extractor"]
    C --> E["YAML Rule Engine"]
    D --> F["Isolation Forest (Joblib)"]
    E --> G["Hybrid Risk Scorer"]
    F --> G
    G --> H["Incidents + Advisory Commands"]
    H --> I["CLI / CSV / JSON / HTML"]
    H --> J["Gradio Dashboard"]
```

## Technology Stack

Python 3.10+ · Pandas · NumPy · Scikit-learn (Isolation Forest) · Joblib · PyYAML · Plotly · Gradio · Pytest · Ruff · GitHub Actions

## Local Installation

```bash
git clone <YOUR_REPO_URL>
cd LogSentinel-AI
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e . --no-deps --no-build-isolation
```

## CLI Usage

```bash
python -m logsentinel --help
python -m logsentinel generate --events 4000 --seed 42
python -m logsentinel train --input datasets/raw
python -m logsentinel evaluate --input datasets/raw --labels datasets/raw/labels.csv
python -m logsentinel analyze --input datasets/raw/auth.log
python -m logsentinel analyze --input datasets/raw/nginx.log
python -m logsentinel report --format html
python -m logsentinel dashboard
```

## Actual Evaluation Results (Synthetic Dataset)

Measured locally via `python -m logsentinel evaluate --input datasets/raw --labels datasets/raw/labels.csv` on 4,000 synthetic events (2,570 five-minute windows; 81 anomalous windows):

| Detector | Precision | Recall | F1-Score | FPR | FNR | TP / FP / FN / TN | PR-AUC |
|---|---:|---:|---:|---:|---:|---|---:|
| Rule-Based | 1.0000 | 0.7037 | 0.8261 | 0.0000 | 0.2963 | 57 / 0 / 24 / 2489 | — |
| Isolation Forest | 0.0649 | 0.9877 | 0.1219 | 0.4628 | 0.0123 | 80 / 1152 / 1 / 1337 | 0.9482 |
| Hybrid (Rule + ML) | 0.0649 | 0.9877 | 0.1219 | 0.4628 | 0.0123 | 80 / 1152 / 1 / 1337 | 0.9415 |

*Note: Isolation Forest's high `PR-AUC` (`0.9482`) shows strong anomaly ranking, while the fixed `contamination=0.12` binary cutoff over-flags when the true window anomaly rate is ~3.15%. Synthetic dataset results do not establish real-world detection accuracy.*

## Testing

```bash
ruff check .
ruff format --check .
pytest -v --cov=logsentinel --cov-report=term-missing
```

## Documentation

- [Architecture](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/architecture.md)
- [Dataset Documentation](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/dataset.md)
- [Detection Rules](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/detection-rules.md)
- [Machine Learning Pipeline](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/machine-learning.md)
- [Troubleshooting Guide](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/troubleshooting.md)
- [Nginx 502 Case Study](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/case-study.md)
- [Limitations](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/limitations.md)
- [Portfolio & Interview Guide](file:///d:/Projects/project-cv-build/LogSentinel%20AI/docs/portfolio.md)

## Security & Privacy

- No automatic IP blocking or firewall modifications.
- Gradio dashboard runs with `share=False` by default.
- HTML reports escape all log-derived text to prevent XSS.
- Uses RFC 5737 / RFC 3849 documentation IPs and synthetic data only.

## License

MIT License — see [LICENSE](file:///d:/Projects/project-cv-build/LogSentinel%20AI/LICENSE).
