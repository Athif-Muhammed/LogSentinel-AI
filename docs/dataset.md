# Dataset Documentation

## Synthetic Log Generation

LogSentinel AI includes a configurable synthetic log generator (`logsentinel.utils.synthetic_generator`) for reproducible experimentation without exposing private or production server logs.

### Included Log Sources & Scenarios

1. **SSH (`auth.log`)**
   - Normal: `Accepted publickey`, `Accepted password`, and occasional legitimate password typos (~3%).
   - Anomalous: SSH brute-force bursts, password spraying across multiple usernames, invalid username probing, and mixed failure-then-success sequences.
   - Addressing: Mixes IPv4 (RFC 5737 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and IPv6 (RFC 3849 `2001:db8::/32`).
2. **Nginx (`nginx.log`)**
   - Normal: HTTP `200`, `301`, occasional `404`/`403` with low response times (`0.015s - 0.48s`).
   - Anomalous: High-rate request bursts (`404`/`403`/`429`), HTTP `500` spikes, and `502`/`503`/`504` gateway failures paired with `[error]` upstream connection-refused lines.
3. **System (`syslog.log`)**
   - Normal: `systemd` service start/stop, `cron` healthchecks.
   - Anomalous: `service_failure` (`status=1/FAILURE`), `oom_event` (`Out of memory: Killed process`), `disk_warning`, and `permission_error`.

### Key Assumptions & Anti-Leakage Design

- **Shared IP Pools**: Normal and abnormal events share overlapping IP pools (simulating NAT/VPN gateways) so detectors cannot rely on memorizing a small list of attacker IPs.
- **Label Separation**: Ground-truth labels (`labels.csv`) are generated alongside raw logs for evaluation only and are never included in raw log lines or `FEATURE_COLUMNS`.
- **Reproducibility**: All generation is controlled by an integer `--seed` (default `42`).
