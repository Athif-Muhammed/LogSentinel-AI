# Changelog

All notable changes to LogSentinel AI will be documented in this file.

## [0.1.0] - 2026-12-18

### Added
- Configurable synthetic log generator for SSH, Nginx (access & error), and Linux system logs with separate ground-truth labels.
- Modular parsers with IPv4/IPv6 validation, timestamp normalization, duplicate detection, and parsing statistics.
- Time-windowed feature engineering (`FEATURE_COLUMNS`) free of IP and label leakage.
- YAML-configurable rule-based detection engine (`configs/detection.yaml`) with advisory Linux troubleshooting commands.
- Unsupervised Isolation Forest pipeline (`AnomalyDetector`) with Joblib persistence and detector evaluation/comparison metrics.
- Hybrid risk-scoring engine and CSV/JSON/XSS-safe HTML report exporters.
- 7-tab Gradio dashboard (`share=False` by default) and `python -m logsentinel` CLI.
- Google Colab notebook (`notebooks/LogSentinel_AI.ipynb`), automated `pytest` suite, and GitHub Actions CI workflow.
