"""CSV, JSON, and XSS-safe HTML incident report exporters."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from logsentinel.detection.rules import Incident


def incidents_to_dataframe(incidents: list[Incident]) -> pd.DataFrame:
    """Convert a list of Incident objects into a flat DataFrame."""
    if not incidents:
        return pd.DataFrame(
            columns=[
                "incident_id",
                "timestamp",
                "incident_type",
                "affected_service",
                "source_ip",
                "severity",
                "detection_source",
                "risk_score",
                "triggered_rule",
                "supporting_evidence",
                "explanation",
                "recommendations",
            ]
        )
    rows = []
    for inc in incidents:
        d = inc.to_dict()
        d["recommendations"] = " ; ".join(inc.recommendations)
        rows.append(d)
    return pd.DataFrame(rows)


def export_incidents_csv(incidents: list[Incident], output_path: str | Path) -> Path:
    """Export incidents to a CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df = incidents_to_dataframe(incidents)
    df.to_csv(path, index=False)
    return path


def export_incidents_json(
    incidents: list[Incident],
    summary: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Export incidents and summary metadata to a JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "incidents": [inc.to_dict() for inc in incidents],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def export_html_report(
    incidents: list[Incident],
    summary: dict[str, Any],
    parsing_stats: dict[str, Any] | None,
    output_path: str | Path,
) -> Path:
    """Export a self-contained, XSS-escaped HTML incident report."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    sev_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#f59e0b",
        "LOW": "#38bdf8",
        "NORMAL": "#22c55e",
    }

    rows_html = []
    for inc in incidents:
        color = sev_colors.get(inc.severity, "#8b949e")
        cmds_html = "<br>".join(
            f"<code>{html.escape(cmd)}</code>" for cmd in inc.recommendations[:4]
        )
        rows_html.append(
            "<tr>"
            f"<td>{html.escape(inc.incident_id)}</td>"
            f"<td>{html.escape(inc.timestamp)}</td>"
            f"<td><span class='badge' style='background:{color}22;color:{color};border:1px solid {color}55'>"
            f"{html.escape(inc.severity)}</span></td>"
            f"<td>{html.escape(inc.detection_source)}</td>"
            f"<td>{inc.risk_score:.1f}</td>"
            f"<td>{html.escape(inc.affected_service)}</td>"
            f"<td><code>{html.escape(inc.source_ip or '-')}</code></td>"
            f"<td><strong>{html.escape(inc.incident_type)}</strong><br>"
            f"<small>{html.escape(inc.explanation)}</small><br>"
            f"<small class='muted'>Evidence: {html.escape(inc.supporting_evidence)}</small></td>"
            f"<td>{cmds_html}</td>"
            "</tr>"
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else "<tr><td colspan='9' style='text-align:center;color:#8b949e'>No incidents detected.</td></tr>"
    )

    stats = parsing_stats or {}
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LogSentinel AI — Security Incident Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #0f1419; color: #e6edf3; margin: 0; padding: 24px; }}
  h1, h2 {{ margin: 0 0 12px 0; }}
  .muted {{ color: #8b949e; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
           gap: 12px; margin: 18px 0 24px 0; }}
  .card {{ background: #161d26; border: 1px solid #26303d; border-radius: 6px; padding: 14px; }}
  .card .label {{ font-size: 12px; color: #8b949e; text-transform: uppercase; }}
  .card .val {{ font-size: 22px; font-weight: 700; font-family: monospace; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #161d26; border: 1px solid #26303d; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #26303d; text-align: left; vertical-align: top; font-size: 13px; }}
  th {{ background: #1b2430; color: #8b949e; font-size: 12px; text-transform: uppercase; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #93c5fd; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .notice {{ margin-top: 20px; padding: 12px; background: #161d26; border-left: 3px solid #3b82f6; font-size: 13px; color: #8b949e; }}
</style>
</head>
<body>
  <h1>LogSentinel AI — Security &amp; Operational Incident Report</h1>
  <p class="muted">Generated: {html.escape(generated_at)}</p>
  <div class="grid">
    <div class="card"><div class="label">Total Lines</div><div class="val">{int(stats.get("total_lines", 0))}</div></div>
    <div class="card"><div class="label">Parsed Lines</div><div class="val">{int(stats.get("parsed_lines", 0))}</div></div>
    <div class="card"><div class="label">Parse Rate</div><div class="val">{float(stats.get("success_rate", 0.0)):.1f}%</div></div>
    <div class="card"><div class="label">Total Incidents</div><div class="val">{int(summary.get("total_incidents", len(incidents)))}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val" style="color:#ef4444">{int(summary.get("critical_incidents", 0))}</div></div>
    <div class="card"><div class="label">Hybrid / ML</div><div class="val">{int(summary.get("hybrid_incidents", 0))} / {int(summary.get("ml_only_incidents", 0))}</div></div>
  </div>
  <h2>Detected Incidents</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Window</th><th>Severity</th><th>Source</th><th>Risk</th>
        <th>Service</th><th>Source IP</th><th>Details &amp; Evidence</th><th>Advisory Commands</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <div class="notice">
    <strong>Advisory Notice:</strong> All troubleshooting commands are recommendations for administrator review.
    ML anomaly scores are uncalibrated Isolation Forest outlier scores, not probabilities.
  </div>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
