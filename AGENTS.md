# AGENTS.md — LogSentinel AI

## 1. Project Objectives

**LogSentinel AI** (*Intelligent Linux Log Analysis and Security Incident Detection*) is an open-source, portfolio-grade security monitoring and troubleshooting system for Linux server logs. It processes SSH authentication logs, Nginx access/error logs, and system logs; detects suspicious activity and operational failures using configurable rules and unsupervised machine learning (Isolation Forest); combines both into a transparent hybrid risk score; and produces actionable Linux troubleshooting guidance, exportable reports, a CLI, a Gradio dashboard, and a Google Colab notebook.

## 2. Architecture Overview

The codebase is organized as a modular Python package under `src/logsentinel/`:

- `config.py`: YAML configuration loading and schema validation (`configs/detection.yaml`).
- `utils/`: Shared utilities (logging, IPv4/IPv6 validation, timestamp normalization, safe file/path handling, synthetic data generator).
- `parsers/`: Modular parsers for SSH (`auth.log`), Nginx access/error logs, and Linux system logs (`syslog`), with validation, duplicate detection, and parsing statistics.
- `features/`: Time-windowed feature engineering producing ML-ready feature matrices without leakage-prone identifiers (no raw IPs or ground-truth labels in features).
- `detection/`: Configurable rule-based detection engine with severity levels (`NORMAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), evidence tracking, and Linux troubleshooting recommendations.
- `ml/`: Unsupervised Isolation Forest training, Joblib persistence, inference, and evaluation (precision, recall, F1, confusion matrix, FPR, FNR, PR curve) plus rule vs. ML vs. hybrid comparison.
- `reporting/`: Hybrid incident scoring, risk explanation, and CSV/JSON/HTML report generation with XSS-safe escaping.
- `dashboard/`: Lightweight Gradio web dashboard with dark infrastructure monitoring aesthetic, Plotly visualizations, and safe local/Colab operation.
- `cli.py` & `__main__.py`: Linux CLI (`python -m logsentinel <command>`).

## 3. Coding Conventions

- **Python version**: Python 3.10+ (compatible with Google Colab CPU runtime, Ubuntu Linux, and Windows).
- **Style & Linting**: Enforced via `ruff check .` and `ruff format --check .` (line length 100, standard PEP 8).
- **Type Hints**: Use standard type annotations (`typing` / built-in generics) on public functions, dataclasses, and module interfaces.
- **Docstrings**: Concise docstrings on all public modules, classes, and functions explaining purpose, arguments, and return values.
- **Modularity**: Keep parsers, feature engineering, detection rules, ML pipeline, reporting, and UI cleanly separated so the CLI, Gradio dashboard, tests, and Colab notebook reuse the exact same library modules.
- **Reproducibility**: All random processes (synthetic log generation, Isolation Forest training, train/eval splits) must accept and use explicit integer `random_state` / `seed` values.

## 4. Development Workflow

1. Inspect existing code and `IMPLEMENTATION.md` before making changes.
2. Implement changes in small, testable increments under `src/logsentinel/`.
3. Write or update unit and integration tests under `tests/`.
4. Run `ruff check .`, `ruff format --check .`, and `pytest --cov=logsentinel --cov-report=term-missing`.
5. Update `IMPLEMENTATION.md` checklist and relevant docs under `docs/`.

## 5. Testing Requirements

- Use `pytest` and `pytest-cov`.
- Target at least **80% test coverage** across core modules in `src/logsentinel/`.
- Cover valid logs, malformed lines, invalid IPs, IPv6, missing fields, empty datasets, duplicates, timestamp normalization, time-window boundaries, rule threshold boundaries, ML training/inference, report exports, CLI commands, and end-to-end pipelines.
- Include realistic edge cases (normal activity that could trigger false positives; stealthy/low-rate abnormal activity).

## 6. Security Requirements

- **No active network/host side effects**: Never block IP addresses, modify `iptables`/`ufw`/`nftables`, or alter SSH/Nginx configs. All remediation commands are advisory only.
- **No hardcoded secrets**: Never commit API keys, tokens, or passwords.
- **Safe file handling**: Validate uploaded file sizes and extensions; prevent path traversal; never expose private uploaded logs via `share=True` in Gradio by default.
- **Safe report rendering**: Escape all dynamic log/evidence strings when generating HTML reports to prevent XSS.
- **Synthetic/sanitized data only**: Use RFC 5737 / RFC 3849 documentation-reserved IP ranges or clearly synthetic data; never include real PII or production logs.

## 7. Documentation Standards

- Every CLI command, config threshold, and metric documented in `README.md` or `docs/` must match the actual implementation.
- Clearly distinguish **demonstration defaults** from production security standards.
- Clearly distinguish **synthetic dataset evaluation** from real-world accuracy.
- Never present Isolation Forest anomaly scores as calibrated probabilities.

## 8. Dependency Management

- Keep dependencies minimal, free, and Colab-compatible (`pandas`, `numpy`, `scikit-learn`, `plotly`, `gradio`, `joblib`, `pyyaml`, `pytest`, `pytest-cov`, `ruff`).
- Do not introduce paid APIs, external databases, or GPU-only packages.

## 9. Rules Against Fabricated Results

- **Never fabricate** test results, coverage percentages, model metrics, confusion matrices, or screenshots.
- Report only actual measured outputs observed from running commands in the current environment.
- If a check cannot be executed (e.g., headless browser screenshot or Colab runtime), explicitly record what could not be run.

## 10. Definition of Done

A feature or phase is done only when:
- Code is implemented in `src/logsentinel/` (no placeholders or pseudocode).
- `ruff check .` and `ruff format --check .` pass with zero errors.
- `pytest` passes with all tests green.
- Documentation and `IMPLEMENTATION.md` reflect the actual state.

## 11. Instructions for Future AI Coding Agents

- Read `AGENTS.md`, `IMPLEMENTATION.md`, and `DESIGN.md` before modifying the repository.
- Preserve existing working functionality and tests.
- Run `pytest -v` and `ruff check .` after every significant edit.
- Never commit `.venv/`, `__pycache__/`, large generated datasets, or secrets.
