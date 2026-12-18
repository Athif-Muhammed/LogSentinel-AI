"""Lightweight Gradio infrastructure security dashboard for LogSentinel AI."""

from __future__ import annotations

import html
import tempfile
from pathlib import Path
from typing import Any

import gradio as gr
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from logsentinel.config import DetectionConfig, load_config
from logsentinel.features.extractor import attach_window_labels, extract_window_features
from logsentinel.ml.anomaly import AnomalyDetector
from logsentinel.ml.evaluation import compare_detectors, compute_classification_metrics
from logsentinel.parsers.unified import parse_log_directory, parse_log_file
from logsentinel.reporting.exporter import (
    export_html_report,
    export_incidents_csv,
    export_incidents_json,
    incidents_to_dataframe,
)
from logsentinel.reporting.hybrid import HybridAnalyzer
from logsentinel.utils.synthetic_generator import generate_synthetic_logs
from logsentinel.utils.validators import sanitize_upload_path

DASHBOARD_CSS = """
body, .gradio-container {
    background-color: #0f1419 !important;
    color: #e6edf3 !important;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
}
.ls-header {
    background: #161d26;
    border: 1px solid #26303d;
    border-radius: 6px;
    padding: 14px 18px;
    margin-bottom: 12px;
}
.ls-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 10px;
    margin-bottom: 12px;
}
.ls-kpi-card {
    background: #161d26;
    border: 1px solid #26303d;
    border-radius: 6px;
    padding: 12px;
}
.ls-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    color: #8b949e;
    letter-spacing: 0.04em;
}
.ls-kpi-val {
    font-size: 22px;
    font-weight: 700;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    color: #e6edf3;
    margin-top: 4px;
}
.ls-notice {
    background: #161d26;
    border-left: 3px solid #3b82f6;
    padding: 10px 14px;
    font-size: 13px;
    color: #8b949e;
    border-radius: 4px;
}
"""

_PLOTLY_LAYOUT = {
    "paper_bgcolor": "#161d26",
    "plot_bgcolor": "#0f1419",
    "font": {"color": "#e6edf3", "size": 12},
    "margin": {"l": 40, "r": 20, "t": 40, "b": 40},
}


def _empty_fig(title: str) -> go.Figure:
    fig = go.Figure()
    fig.update_layout(title=title, **_PLOTLY_LAYOUT)
    fig.add_annotation(
        text="No data available",
        xref="paper",
        yref="paper",
        x=0.5,
        y=0.5,
        showarrow=False,
        font={"color": "#8b949e", "size": 14},
    )
    return fig


def _render_kpi_html(state: dict[str, Any]) -> str:
    stats = state.get("parsing_stats", {})
    summary = state.get("summary", {})
    events_df: pd.DataFrame = state.get("events_df", pd.DataFrame())
    unique_ips = (
        int(events_df["source_ip"].dropna().nunique())
        if not events_df.empty and "source_ip" in events_df.columns
        else 0
    )
    ml_count = int(summary.get("ml_only_incidents", 0)) + int(summary.get("hybrid_incidents", 0))
    cards = [
        ("Total Lines", str(stats.get("total_lines", 0))),
        ("Parsed Logs", str(stats.get("parsed_lines", 0))),
        ("Parse Rate", f"{float(stats.get('success_rate', 0.0)):.1f}%"),
        ("Incidents", str(summary.get("total_incidents", 0))),
        ("Critical", str(summary.get("critical_incidents", 0))),
        ("Unique IPs", str(unique_ips)),
        ("ML Anomalies", str(ml_count)),
    ]
    cards_html = "".join(
        f"<div class='ls-kpi-card'><div class='ls-kpi-label'>{html.escape(lbl)}</div>"
        f"<div class='ls-kpi-val'>{html.escape(val)}</div></div>"
        for lbl, val in cards
    )
    return f"<div class='ls-kpi-grid'>{cards_html}</div>"


def _run_pipeline_on_dir(
    data_dir: Path,
    cfg: DetectionConfig,
) -> dict[str, Any]:
    events_df, stats = parse_log_directory(data_dir)
    return _analyze_parsed(events_df, stats.to_dict(), cfg, labels_path=data_dir / "labels.csv")


def _analyze_parsed(
    events_df: pd.DataFrame,
    stats_dict: dict[str, Any],
    cfg: DetectionConfig,
    labels_path: Path | None = None,
) -> dict[str, Any]:
    if events_df.empty:
        return {
            "events_df": events_df,
            "features_df": pd.DataFrame(),
            "parsing_stats": stats_dict,
            "incidents": [],
            "window_results": pd.DataFrame(),
            "summary": {"total_incidents": 0, "critical_incidents": 0},
            "eval_df": pd.DataFrame(),
            "cm_data": None,
            "status": "Parsed 0 valid log events.",
        }

    features_df = extract_window_features(
        events_df, window_minutes=cfg.feature_engineering.window_minutes
    )
    detector = AnomalyDetector(
        contamination=cfg.ml.contamination,
        n_estimators=cfg.ml.n_estimators,
        random_state=cfg.ml.random_state,
    )
    detector.fit(features_df)
    ml_preds = detector.predict(features_df)

    hybrid = HybridAnalyzer(cfg)
    result = hybrid.analyze(features_df, ml_preds)

    eval_df = pd.DataFrame()
    cm_data = None
    if labels_path is not None and labels_path.exists():
        labels_df = pd.read_csv(labels_path)
        y_true = attach_window_labels(
            features_df, labels_df, window_minutes=cfg.feature_engineering.window_minutes
        )
        eval_df = compare_detectors(
            y_true=y_true,
            rule_preds=result.window_results["rule_flagged"],
            ml_preds=result.window_results["ml_flagged"],
            ml_scores=result.window_results["ml_anomaly_score"],
            hybrid_preds=result.window_results["hybrid_flagged"],
            hybrid_scores=result.window_results["hybrid_risk_score"],
        )
        ml_metrics = compute_classification_metrics(
            y_true,
            result.window_results["ml_flagged"],
            result.window_results["ml_anomaly_score"],
        )
        cm_data = [[ml_metrics["tn"], ml_metrics["fp"]], [ml_metrics["fn"], ml_metrics["tp"]]]

    return {
        "events_df": events_df,
        "features_df": features_df,
        "parsing_stats": stats_dict,
        "incidents": result.incidents,
        "window_results": result.window_results,
        "summary": result.summary,
        "eval_df": eval_df,
        "cm_data": cm_data,
        "status": f"Analyzed {len(events_df)} events across {len(features_df)} windows; detected {len(result.incidents)} incidents.",
    }


def _build_visuals(state: dict[str, Any]) -> tuple[Any, ...]:
    events_df: pd.DataFrame = state.get("events_df", pd.DataFrame())
    window_df: pd.DataFrame = state.get("window_results", pd.DataFrame())
    incidents = state.get("incidents", [])
    inc_df = incidents_to_dataframe(incidents)

    # 1. Overview Timeline
    if not events_df.empty:
        tl = events_df.copy()
        tl["minute"] = pd.to_datetime(tl["timestamp"]).dt.floor("5min")
        tl_grp = tl.groupby(["minute", "service"]).size().reset_index(name="events")
        fig_timeline = px.line(
            tl_grp, x="minute", y="events", color="service", title="Log Volume Timeline (5-min)"
        )
        fig_timeline.update_layout(**_PLOTLY_LAYOUT)
    else:
        fig_timeline = _empty_fig("Log Volume Timeline (5-min)")

    # 2. ML Anomaly Score Histogram
    if not window_df.empty and "ml_anomaly_score" in window_df.columns:
        fig_anom = px.histogram(
            window_df,
            x="ml_anomaly_score",
            color="ml_flagged",
            nbins=30,
            title="Isolation Forest Anomaly Score Distribution (Uncalibrated)",
        )
        fig_anom.update_layout(**_PLOTLY_LAYOUT)
    else:
        fig_anom = _empty_fig("Isolation Forest Anomaly Score Distribution")

    # 3. Confusion Matrix
    cm_data = state.get("cm_data")
    if cm_data is not None:
        fig_cm = go.Figure(
            data=go.Heatmap(
                z=cm_data,
                x=["Pred Normal", "Pred Anomaly"],
                y=["Actual Normal", "Actual Anomaly"],
                text=cm_data,
                texttemplate="%{text}",
                colorscale="Blues",
            )
        )
        fig_cm.update_layout(
            title="Isolation Forest Confusion Matrix (Window-Level)", **_PLOTLY_LAYOUT
        )
    else:
        fig_cm = _empty_fig("Confusion Matrix (Requires Ground-Truth Labels)")

    # 4. SSH Auth Breakdown
    if not events_df.empty and (events_df["service"] == "ssh").any():
        ssh_counts = (
            events_df[events_df["service"] == "ssh"]["event_type"].value_counts().reset_index()
        )
        ssh_counts.columns = ["event_type", "count"]
        fig_ssh = px.bar(ssh_counts, x="event_type", y="count", title="SSH Authentication Events")
        fig_ssh.update_layout(**_PLOTLY_LAYOUT)
    else:
        fig_ssh = _empty_fig("SSH Authentication Events")

    # 5. HTTP Status Distribution
    if not events_df.empty and events_df["http_status"].notna().any():
        http_counts = (
            events_df["http_status"].dropna().astype(int).astype(str).value_counts().reset_index()
        )
        http_counts.columns = ["http_status", "count"]
        fig_http = px.bar(http_counts, x="http_status", y="count", title="Nginx HTTP Status Codes")
        fig_http.update_layout(**_PLOTLY_LAYOUT)
    else:
        fig_http = _empty_fig("Nginx HTTP Status Codes")

    # 6. System Event Breakdown
    if not events_df.empty and (events_df["service"] == "system").any():
        sys_counts = (
            events_df[events_df["service"] == "system"]["event_type"].value_counts().reset_index()
        )
        sys_counts.columns = ["event_type", "count"]
        fig_sys = px.bar(sys_counts, x="event_type", y="count", title="System & Service Events")
        fig_sys.update_layout(**_PLOTLY_LAYOUT)
    else:
        fig_sys = _empty_fig("System & Service Events")

    eval_df = state.get("eval_df", pd.DataFrame())
    stats_df = pd.DataFrame([state.get("parsing_stats", {})])
    if "sample_errors" in stats_df.columns:
        stats_df = stats_df.drop(columns=["sample_errors"])

    inc_display = (
        inc_df[
            [
                "incident_id",
                "timestamp",
                "severity",
                "detection_source",
                "risk_score",
                "affected_service",
                "source_ip",
                "incident_type",
                "explanation",
            ]
        ]
        if not inc_df.empty
        else inc_df
    )

    logs_display = events_df.head(100) if not events_df.empty else events_df

    return (
        _render_kpi_html(state),
        state.get("status", "Ready"),
        fig_timeline,
        inc_display.head(15),
        logs_display,
        inc_display,
        fig_anom,
        fig_cm,
        eval_df,
        fig_ssh,
        fig_http,
        fig_sys,
        stats_df,
    )


def create_dashboard(config_path: str | Path | None = None) -> gr.Blocks:
    """Create and return the LogSentinel AI Gradio Blocks application."""
    cfg = load_config(config_path)
    demo_dir = Path(tempfile.mkdtemp(prefix="logsentinel_demo_"))
    generate_synthetic_logs(demo_dir, total_events=600, seed=42)
    initial_state = _run_pipeline_on_dir(demo_dir, cfg)

    with gr.Blocks(title="LogSentinel AI — Security & Log Analytics") as demo:
        app_state = gr.State(initial_state)

        gr.HTML(
            "<div class='ls-header'>"
            "<h2 style='margin:0;color:#e6edf3'>LogSentinel AI</h2>"
            "<div style='color:#8b949e;font-size:13px'>Intelligent Linux Log Analysis &amp; Security Incident Detection</div>"
            "</div>"
        )
        kpi_html = gr.HTML(_render_kpi_html(initial_state))
        status_md = gr.Markdown(f"**Status:** {initial_state['status']}")

        with gr.Tabs():
            with gr.Tab("Overview"):
                overview_timeline = gr.Plot()
                gr.Markdown("### Top Security & Operational Incidents")
                overview_incidents = gr.Dataframe(interactive=False)

            with gr.Tab("Log Explorer"):
                with gr.Row():
                    svc_filter = gr.Dropdown(
                        choices=["all", "ssh", "nginx", "system"], value="all", label="Service"
                    )
                    sev_filter = gr.Dropdown(
                        choices=["all", "INFO", "WARNING", "ERROR", "CRITICAL"],
                        value="all",
                        label="Severity",
                    )
                    ip_filter = gr.Textbox(label="Source IP contains", placeholder="e.g. 203.0.113")
                    text_filter = gr.Textbox(
                        label="Message search", placeholder="e.g. Failed password"
                    )
                    filter_btn = gr.Button("Apply Filters", variant="primary")
                log_table = gr.Dataframe(interactive=False)

            with gr.Tab("Security Incidents"):
                incidents_table = gr.Dataframe(interactive=False)
                inc_id_input = gr.Textbox(
                    label="Inspect Incident ID for Troubleshooting Commands",
                    placeholder="e.g. INC-0001",
                )
                inspect_btn = gr.Button("Show Troubleshooting Details")
                inc_detail_md = gr.Markdown(
                    "Select or enter an Incident ID to view evidence and advisory commands."
                )

            with gr.Tab("Machine Learning Analysis"):
                gr.HTML(
                    "<div class='ls-notice'><strong>Model Notice:</strong> Isolation Forest anomaly scores are "
                    "uncalibrated outlier scores (higher = more unusual), not probabilities. Synthetic dataset "
                    "metrics do not establish real-world production detection accuracy.</div>"
                )
                with gr.Row():
                    ml_hist_plot = gr.Plot()
                    ml_cm_plot = gr.Plot()
                gr.Markdown("### Detector Comparison (Rule-Based vs. Isolation Forest vs. Hybrid)")
                ml_eval_table = gr.Dataframe(interactive=False)

            with gr.Tab("Infrastructure Analysis"):
                with gr.Row():
                    infra_ssh_plot = gr.Plot()
                    infra_http_plot = gr.Plot()
                infra_sys_plot = gr.Plot()

            with gr.Tab("Report Center"):
                gr.Markdown(
                    "Export the current analysis results as CSV, JSON, or self-contained HTML."
                )
                with gr.Row():
                    export_csv_btn = gr.Button("Generate CSV Report")
                    export_json_btn = gr.Button("Generate JSON Report")
                    export_html_btn = gr.Button("Generate HTML Report")
                report_file = gr.File(label="Download Generated Report")

            with gr.Tab("Dataset Management"):
                with gr.Row():
                    gen_events = gr.Slider(
                        100, 5000, value=1000, step=100, label="Synthetic Events"
                    )
                    gen_seed = gr.Number(value=42, precision=0, label="Random Seed")
                    gen_btn = gr.Button("Generate & Analyze Demo Dataset", variant="primary")
                with gr.Row():
                    upload_file = gr.File(label="Upload .log / .txt file (processed locally)")
                    upload_type = gr.Dropdown(
                        choices=["auto", "ssh", "nginx", "system"], value="auto", label="Log Format"
                    )
                    upload_btn = gr.Button("Analyze Uploaded File")
                gr.Markdown("### Parsing Statistics")
                parse_stats_table = gr.Dataframe(interactive=False)

        # --- Event Handlers ---
        all_outputs = [
            kpi_html,
            status_md,
            overview_timeline,
            overview_incidents,
            log_table,
            incidents_table,
            ml_hist_plot,
            ml_cm_plot,
            ml_eval_table,
            infra_ssh_plot,
            infra_http_plot,
            infra_sys_plot,
            parse_stats_table,
        ]

        demo.load(fn=lambda s: _build_visuals(s), inputs=[app_state], outputs=all_outputs)

        def on_filter(
            state: dict[str, Any], svc: str, sev: str, ip_q: str, txt_q: str
        ) -> pd.DataFrame:
            df: pd.DataFrame = state.get("events_df", pd.DataFrame())
            if df.empty:
                return df
            out = df.copy()
            if svc != "all":
                out = out[out["service"] == svc]
            if sev != "all":
                out = out[out["severity"] == sev]
            if ip_q and ip_q.strip():
                out = out[
                    out["source_ip"].fillna("").str.contains(ip_q.strip(), case=False, regex=False)
                ]
            if txt_q and txt_q.strip():
                out = out[
                    out["raw_message"]
                    .fillna("")
                    .str.contains(txt_q.strip(), case=False, regex=False)
                ]
            return out.head(200)

        filter_btn.click(
            fn=on_filter,
            inputs=[app_state, svc_filter, sev_filter, ip_filter, text_filter],
            outputs=[log_table],
        )

        def on_inspect_incident(state: dict[str, Any], inc_id: str) -> str:
            target = (inc_id or "").strip().upper()
            for inc in state.get("incidents", []):
                if inc.incident_id.upper() == target:
                    cmds = "\n".join(f"- `{c}`" for c in inc.recommendations)
                    return (
                        f"### {inc.incident_id} — {inc.incident_type} ({inc.severity})\n"
                        f"- **Service:** `{inc.affected_service}` | **Source IP:** `{inc.source_ip or 'N/A'}`\n"
                        f"- **Detection:** `{inc.detection_source}` | **Risk Score:** `{inc.risk_score}`\n"
                        f"- **Rule:** `{inc.triggered_rule}`\n"
                        f"- **Evidence:** {inc.supporting_evidence}\n"
                        f"- **Explanation:** {inc.explanation}\n\n"
                        f"**Advisory Linux Commands (review before running):**\n{cmds}"
                    )
            return f"Incident `{target}` not found in current analysis."

        inspect_btn.click(
            fn=on_inspect_incident, inputs=[app_state, inc_id_input], outputs=[inc_detail_md]
        )

        def on_generate(n_events: int, seed_val: float) -> tuple[Any, ...]:
            tmp_dir = Path(tempfile.mkdtemp(prefix="logsentinel_gen_"))
            generate_synthetic_logs(tmp_dir, total_events=int(n_events), seed=int(seed_val))
            new_state = _run_pipeline_on_dir(tmp_dir, cfg)
            return (new_state, *_build_visuals(new_state))

        gen_btn.click(
            fn=on_generate, inputs=[gen_events, gen_seed], outputs=[app_state, *all_outputs]
        )

        def on_upload(file_obj: Any, fmt: str) -> tuple[Any, ...]:
            if file_obj is None:
                return (initial_state, *_build_visuals(initial_state))
            try:
                safe_path = sanitize_upload_path(
                    file_obj.name if hasattr(file_obj, "name") else str(file_obj)
                )
                df, stats = parse_log_file(safe_path, log_type=fmt)
                new_state = _analyze_parsed(df, stats.to_dict(), cfg, labels_path=None)
            except Exception as exc:
                new_state = {
                    **initial_state,
                    "status": f"Upload error: {exc}",
                }
            return (new_state, *_build_visuals(new_state))

        upload_btn.click(
            fn=on_upload, inputs=[upload_file, upload_type], outputs=[app_state, *all_outputs]
        )

        def on_export(state: dict[str, Any], fmt: str) -> str:
            out_dir = Path(tempfile.mkdtemp(prefix="logsentinel_rpt_"))
            incidents = state.get("incidents", [])
            summary = state.get("summary", {})
            stats = state.get("parsing_stats", {})
            if fmt == "csv":
                return str(export_incidents_csv(incidents, out_dir / "incidents.csv"))
            if fmt == "json":
                return str(export_incidents_json(incidents, summary, out_dir / "incidents.json"))
            return str(
                export_html_report(incidents, summary, stats, out_dir / "incident_report.html")
            )

        export_csv_btn.click(
            fn=lambda s: on_export(s, "csv"), inputs=[app_state], outputs=[report_file]
        )
        export_json_btn.click(
            fn=lambda s: on_export(s, "json"), inputs=[app_state], outputs=[report_file]
        )
        export_html_btn.click(
            fn=lambda s: on_export(s, "html"), inputs=[app_state], outputs=[report_file]
        )

    return demo


def launch_dashboard(
    host: str = "127.0.0.1",
    port: int = 7860,
    share: bool = False,
    config_path: str | Path | None = None,
) -> None:
    """Launch the Gradio dashboard (defaults to local-only ``share=False``)."""
    demo = create_dashboard(config_path=config_path)
    demo.launch(server_name=host, server_port=port, share=share, css=DASHBOARD_CSS)
