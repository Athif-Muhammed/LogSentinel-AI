# Security Policy

## Scope & Design Guarantees

- **Advisory Only**: LogSentinel AI never blocks IP addresses, modifies `iptables`/`ufw`/`nftables`, or alters SSH/Nginx configurations.
- **Privacy**: The Gradio dashboard defaults to `share=False` so uploaded logs are not exposed via public tunnels.
- **XSS Prevention**: HTML incident reports escape all log-derived fields using `html.escape()`.
- **No Secrets**: Never commit API keys, tokens, or real server logs.

## Reporting a Vulnerability

Please open a private security advisory or issue without attaching sensitive production log data.
