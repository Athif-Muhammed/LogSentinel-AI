# Linux Troubleshooting Guide

All commands listed by LogSentinel AI are **advisory recommendations** for human administrators to review and execute manually. LogSentinel AI never modifies firewall rules, SSH configuration, or running services.

## 1. SSH Incidents

```bash
# Inspect recent SSH authentication logs
sudo journalctl -u ssh -u sshd --since '1 hour ago'

# Check recent failed login attempts (requires root)
sudo lastb -n 25

# Check recent successful logins
sudo last -n 20

# Inspect active SSH TCP connections
sudo ss -tnp | grep :22

# Check Fail2Ban jail status (if installed)
sudo fail2ban-client status sshd
```

## 2. Nginx Incidents

```bash
# Validate Nginx configuration syntax
sudo nginx -t

# Check Nginx service status and recent error logs
sudo systemctl status nginx
sudo journalctl -u nginx -n 50 --no-pager

# Test upstream health directly
curl -i http://127.0.0.1:8000/api/v1/health

# Inspect containerized upstream services (if applicable)
docker ps --all
docker logs --tail 50 app-backend
```

## 3. System Resource Incidents

```bash
# Check memory usage and swap
free -h

# Check disk space and large log directories
df -h
sudo du -xhd 1 /var/log | sort -hr | head -n 15

# Check system load, uptime, and top memory/CPU consumers
uptime
ps aux --sort=-%mem | head -n 15
top -b -n 1 -o %MEM | head -n 20

# Inspect kernel OOM killer messages
sudo journalctl -k | grep -i -E 'oom|killed process'
```
