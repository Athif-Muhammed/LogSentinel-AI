# Case Study: Troubleshooting an Nginx 502 Bad Gateway Incident (Simulated)

> **Note:** This case study demonstrates LogSentinel AI's detection and troubleshooting workflow on a **simulated** incident. It is not a report from a live production server.

## 1. Detection of the Gateway Error

During analysis of `nginx.log`, LogSentinel AI's parser extracted multiple `502 Bad Gateway` responses on `GET /api/v1/orders` accompanied by elevated response times (`2.8s - 10.2s`) and Nginx `[error]` log entries:

```text
2026/12/18 09:14:22 [error] 1421#1421: *318 connect() failed (111: Connection refused) while connecting to upstream, client: 192.0.2.15, server: api.internal.example, request: "GET /api/v1/orders HTTP/1.1", upstream: "http://127.0.0.1:8000/api/v1/orders"
```

The `nginx_gateway_failure` rule (`nginx_gateway_error_count >= 3`) triggered with `HIGH`/`CRITICAL` severity, and Isolation Forest flagged the window as a statistical outlier due to the simultaneous spike in `nginx_gateway_error_count` and `nginx_max_response_time`.

## 2. Inspection of Relevant Logs

Following LogSentinel AI's advisory commands, an administrator inspects Nginx configuration, service status, and recent logs:

```bash
sudo nginx -t
sudo systemctl status nginx
sudo journalctl -u nginx -n 50 --no-pager
```

And checks the upstream application logs:

```bash
sudo systemctl status app-backend.service
# or if containerized:
docker ps --all
docker logs --tail 50 app-backend
```

## 3. Identifying the Possible Unavailable Upstream Service

The `connect() failed (111: Connection refused)` message indicates Nginx itself is running and accepting client connections, but nothing is listening on `127.0.0.1:8000`. Cross-referencing `syslog.log` around the same timestamp shows:

```text
Dec 18 09:14:10 prod-web-01 systemd[1]: app-backend.service: Main process exited, code=exited, status=1/FAILURE
```

## 4. Suggested Service Recovery Procedure

1. Review `app-backend` logs (`journalctl -u app-backend -n 100`) to identify why the process exited (e.g., OOM, missing env var, or port conflict).
2. Restart the upstream service once the root cause is addressed:
   ```bash
   sudo systemctl restart app-backend.service
   ```
   *(or `docker restart app-backend`)*

## 5. Verification Using an HTTP Request

Verify both the upstream directly and the Nginx reverse proxy:

```bash
curl -i http://127.0.0.1:8000/api/v1/health
curl -i http://127.0.0.1/api/v1/orders
```

A `200 OK` response confirms the upstream is healthy and Nginx is proxying requests normally.
