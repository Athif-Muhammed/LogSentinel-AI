# Architecture — LogSentinel AI

## System Overview

LogSentinel AI follows a modular, layered pipeline designed for reproducibility, low resource usage (CPU-only, no external database), and reuse across CLI, Gradio dashboard, and Google Colab.

```mermaid
flowchart LR
    A["Raw Logs (SSH, Nginx, Syslog)"] --> B["Modular Parsers & Validators"]
    B --> C["Normalized Event DataFrame + Parsing Stats"]
    C --> D["Time-Window Feature Extractor (5-min)"]
    C --> E["Rule-Based Detection Engine (YAML)"]
    D --> F["Isolation Forest Pipeline (Joblib)"]
    E --> G["Hybrid Risk Scorer"]
    F --> G
    G --> H["Incidents + Advisory Linux Commands"]
    H --> I["CLI / CSV / JSON / HTML Reports"]
    H --> J["Gradio Dashboard"]
```

## Module Responsibilities

- `logsentinel.config`: Loads and validates `configs/detection.yaml`.
- `logsentinel.utils.validators`: IPv4/IPv6 validation, timestamp normalization, and safe upload path checks.
- `logsentinel.utils.synthetic_generator`: Reproducible synthetic log generator using RFC 5737 / RFC 3849 documentation IPs.
- `logsentinel.parsers`: Line-level parsers for OpenSSH (`auth.log`), Nginx access & error logs, and Linux `syslog`, tracking malformed lines, invalid IPs, and duplicates.
- `logsentinel.features`: Aggregates events into fixed time windows (`window_minutes=5`) without leaking raw IPs or labels into `FEATURE_COLUMNS`.
- `logsentinel.detection`: Evaluates behavioral thresholds and attaches human-readable explanations and advisory Linux CLI commands.
- `logsentinel.ml`: Unsupervised `IsolationForest` wrapped in a Scikit-learn `Pipeline` (`SimpleImputer` + `StandardScaler` + `IsolationForest`) with evaluation metrics and detector comparison.
- `logsentinel.reporting`: Combines rule and ML signals into a transparent `0-100` risk score and exports CSV, JSON, and XSS-escaped HTML reports.
- `logsentinel.dashboard`: 7-tab Gradio monitoring interface (`share=False` by default).
- `logsentinel.cli`: `python -m logsentinel` command-line interface.
