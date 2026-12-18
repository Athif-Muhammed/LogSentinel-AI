# Limitations and Scope

1. **Synthetic Evaluation vs. Real-World Accuracy**: All bundled datasets and evaluation metrics are derived from synthetic logs generated with fixed seeds. High precision/recall on synthetic data does **not** establish real-world production detection accuracy.
2. **Demonstration Thresholds**: Default thresholds in `configs/detection.yaml` are demonstration defaults, not universal production security baselines.
3. **Uncalibrated ML Scores**: Isolation Forest `anomaly_score` values are uncalibrated relative outlier scores, not calibrated probabilities of compromise.
4. **No Automated Active Defense**: LogSentinel AI does not block IP addresses, modify firewalls (`ufw`/`iptables`/`nftables`), or restart services. All troubleshooting commands are advisory.
5. **Batch / File-Based Processing**: The current version processes log files and directories in batch windows rather than streaming real-time `systemd-journald` or syslog sockets.
6. **Single-Host / Uncorrelated Logs**: While multi-service logs (`ssh`, `nginx`, `system`) can be analyzed together, cross-host distributed correlation is outside the current scope.
