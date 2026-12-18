# Detection Rules

Detection thresholds are configured in [configs/detection.yaml](file:///d:/Projects/project-cv-build/LogSentinel%20AI/configs/detection.yaml).

> **Important:** Default thresholds are **demonstration defaults** for synthetic/lab datasets, **not** universal production security standards. Tune them per host role, traffic volume, and baseline behavior.

## Supported Rules

| Rule / Incident Type | Service | Default Trigger | Default Severity |
|---|---|---|---|
| `ssh_brute_force` | `ssh` | `ssh_failed_attempts >= 8` or `ssh_peak_failures_5m >= 8` | `HIGH` / `CRITICAL` |
| `ssh_repeated_failures` | `ssh` | `ssh_failed_attempts >= 4` | `MEDIUM` |
| `ssh_password_spray` | `ssh` | `ssh_unique_usernames >= 5` & `ssh_failed_attempts >= 5` | `HIGH` |
| `ssh_user_probe` | `ssh` | `ssh_invalid_user_attempts >= 4` | `MEDIUM` |
| `ssh_high_failure_ratio` | `ssh` | `ssh_failure_ratio >= 0.75` (min 6 attempts) | `MEDIUM` |
| `nginx_excessive_requests` | `nginx` | `nginx_total_requests >= 60` | `MEDIUM` / `HIGH` |
| `nginx_elevated_errors` | `nginx` | `nginx_error_ratio >= 0.35` (min 15 requests) | `MEDIUM` |
| `nginx_gateway_failure` | `nginx` | `nginx_gateway_error_count >= 3` | `HIGH` / `CRITICAL` |
| `system_service_failure` | `system` | `system_service_failures >= 2` | `HIGH` |
| `system_disk_warning` | `system` | `system_disk_warnings >= 1` | `MEDIUM` |
| `system_oom_event` | `system` | `system_oom_events >= 1` | `CRITICAL` |

Single isolated authentication failures (e.g., a user mistyping a password once) are intentionally ignored by brute-force rules to reduce false positives.
