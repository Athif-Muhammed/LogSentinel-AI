"""Advisory Linux troubleshooting commands for detected security & operational incidents.

All commands are recommendations for a human administrator to review and run manually.
LogSentinel AI never executes active blocking or modifies firewall/SSH/Nginx settings.
"""

from __future__ import annotations

RECOMMENDATION_MAP: dict[str, list[str]] = {
    "ssh_brute_force": [
        "sudo journalctl -u ssh -u sshd --since '1 hour ago' | grep -i failed",
        "sudo lastb -n 25",
        "sudo last -n 20",
        "sudo ss -tnp | grep :22",
        "sudo fail2ban-client status sshd",
        "sudo systemctl status sshd",
    ],
    "ssh_password_spray": [
        "sudo journalctl -u sshd --since '2 hours ago' | grep 'Failed password'",
        "sudo lastb -a -n 30",
        "sudo fail2ban-client status sshd",
        "sudo ss -tulnp | grep :22",
    ],
    "ssh_user_probe": [
        "sudo journalctl -u sshd --since '1 hour ago' | grep 'Invalid user'",
        "sudo lastb -n 20",
        "sudo systemctl status sshd",
    ],
    "ssh_repeated_failures": [
        "sudo journalctl -u sshd --since '30 minutes ago'",
        "sudo last -n 15",
        "sudo lastb -n 15",
    ],
    "ssh_high_failure_ratio": [
        "sudo journalctl -u sshd --since '1 hour ago'",
        "sudo lastb -n 20",
        "sudo fail2ban-client status sshd",
    ],
    "nginx_excessive_requests": [
        "sudo journalctl -u nginx --since '30 minutes ago'",
        "sudo ss -tn state established '( dport = :80 or dport = :443 )'",
        "sudo nginx -t && sudo systemctl status nginx",
    ],
    "nginx_elevated_errors": [
        "sudo journalctl -u nginx --since '1 hour ago' -p err",
        "sudo nginx -t",
        "sudo systemctl status nginx",
        "curl -I http://127.0.0.1/api/v1/health",
    ],
    "nginx_gateway_failure": [
        "sudo nginx -t",
        "sudo systemctl status nginx",
        "sudo journalctl -u nginx -n 50 --no-pager",
        "curl -i http://127.0.0.1:8000/api/v1/health",
        "docker ps --all",
        "docker logs --tail 50 app-backend",
    ],
    "system_service_failure": [
        "sudo systemctl --failed",
        "sudo journalctl -p err -n 50 --no-pager",
        "sudo systemctl status app-backend.service",
    ],
    "system_disk_warning": [
        "df -h",
        "sudo du -xhd 1 /var/log | sort -hr | head -n 15",
        "sudo journalctl --disk-usage",
    ],
    "system_oom_event": [
        "free -h",
        "uptime",
        "ps aux --sort=-%mem | head -n 15",
        "top -b -n 1 -o %MEM | head -n 20",
        "sudo journalctl -k | grep -i -E 'oom|killed process'",
    ],
    "ml_anomaly": [
        "sudo journalctl --since '1 hour ago' -p warning",
        "uptime && free -h && df -h",
        "sudo ss -tulnp",
    ],
}


def get_recommendations(incident_type: str) -> list[str]:
    """Return advisory Linux CLI commands for a given incident type."""
    return list(RECOMMENDATION_MAP.get(incident_type, RECOMMENDATION_MAP["ml_anomaly"]))
