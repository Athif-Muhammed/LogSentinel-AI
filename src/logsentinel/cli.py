"""Command-line interface for LogSentinel AI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

from logsentinel import __version__
from logsentinel.config import load_config
from logsentinel.features.extractor import (
    attach_window_labels,
    export_features_csv,
    extract_window_features,
)
from logsentinel.ml.anomaly import AnomalyDetector
from logsentinel.ml.evaluation import compare_detectors
from logsentinel.parsers.unified import parse_log_directory, parse_log_file
from logsentinel.reporting.exporter import (
    export_html_report,
    export_incidents_csv,
    export_incidents_json,
)
from logsentinel.reporting.hybrid import HybridAnalyzer
from logsentinel.utils.synthetic_generator import generate_synthetic_logs


def _load_events(input_path: Path, log_type: str = "auto"):
    if input_path.is_dir():
        return parse_log_directory(input_path)
    if input_path.is_file():
        return parse_log_file(input_path, log_type=log_type)
    raise FileNotFoundError(f"Input path does not exist: {input_path}")


def _cmd_generate(args: argparse.Namespace) -> int:
    summary = generate_synthetic_logs(
        output_dir=args.output_dir,
        total_events=args.events,
        seed=args.seed,
        anomaly_ratio=args.anomaly_ratio,
    )
    print(
        f"Generated {summary.total_events} events "
        f"(SSH={summary.ssh_events}, Nginx={summary.nginx_events}, System={summary.system_events}, "
        f"Anomalous={summary.anomalous_events}) -> {summary.output_dir}"
    )
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    events_df, stats = _load_events(Path(args.input))
    if events_df.empty:
        print("Error: No valid log events parsed for training.", file=sys.stderr)
        return 1
    features_df = extract_window_features(
        events_df, window_minutes=cfg.feature_engineering.window_minutes
    )
    export_features_csv(features_df, Path("datasets/processed/features.csv"))

    detector = AnomalyDetector(
        contamination=cfg.ml.contamination,
        n_estimators=cfg.ml.n_estimators,
        random_state=cfg.ml.random_state,
    )
    detector.fit(features_df)
    saved = detector.save(args.output)
    print(
        f"Trained Isolation Forest on {len(features_df)} windows "
        f"(parsed={stats.parsed_lines}/{stats.total_lines}) -> {saved}"
    )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    events_df, stats = _load_events(Path(args.input), log_type=args.log_type)
    print(
        f"Parsed {stats.parsed_lines}/{stats.total_lines} lines "
        f"(success_rate={stats.success_rate}%, malformed={stats.malformed_lines}, "
        f"invalid_ip={stats.invalid_ip_lines}, duplicates={stats.duplicate_lines})"
    )
    if events_df.empty:
        print("No valid events to analyze.")
        return 0

    features_df = extract_window_features(
        events_df, window_minutes=cfg.feature_engineering.window_minutes
    )
    model_path = Path(args.model)
    if model_path.exists():
        detector = AnomalyDetector.load(model_path)
    else:
        detector = AnomalyDetector(
            contamination=cfg.ml.contamination,
            n_estimators=cfg.ml.n_estimators,
            random_state=cfg.ml.random_state,
        ).fit(features_df)
    ml_preds = detector.predict(features_df)

    result = HybridAnalyzer(cfg).analyze(features_df, ml_preds)
    out_dir = Path(args.output_dir)
    csv_p = export_incidents_csv(result.incidents, out_dir / "incidents.csv")
    json_p = export_incidents_json(result.incidents, result.summary, out_dir / "incidents.json")
    html_p = export_html_report(
        result.incidents, result.summary, stats.to_dict(), out_dir / "incident_report.html"
    )
    print(
        f"Detected {result.summary['total_incidents']} incidents "
        f"(CRITICAL={result.summary['critical_incidents']}, HIGH={result.summary['high_incidents']}, "
        f"HYBRID={result.summary['hybrid_incidents']}, ML_ONLY={result.summary['ml_only_incidents']})"
    )
    print(f"Reports written: {csv_p}, {json_p}, {html_p}")
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    input_dir = Path(args.input)
    labels_path = Path(args.labels)
    if not labels_path.exists():
        print(f"Error: Ground-truth labels file not found: {labels_path}", file=sys.stderr)
        return 1

    events_df, _ = _load_events(input_dir)
    if events_df.empty:
        print("Error: No valid events found for evaluation.", file=sys.stderr)
        return 1

    features_df = extract_window_features(
        events_df, window_minutes=cfg.feature_engineering.window_minutes
    )
    labels_df = pd.read_csv(labels_path)
    y_true = attach_window_labels(
        features_df, labels_df, window_minutes=cfg.feature_engineering.window_minutes
    )

    model_path = Path(args.model)
    if model_path.exists():
        detector = AnomalyDetector.load(model_path)
    else:
        detector = AnomalyDetector(
            contamination=cfg.ml.contamination,
            n_estimators=cfg.ml.n_estimators,
            random_state=cfg.ml.random_state,
        ).fit(features_df)
    ml_preds = detector.predict(features_df)
    result = HybridAnalyzer(cfg).analyze(features_df, ml_preds)

    comp = compare_detectors(
        y_true=y_true,
        rule_preds=result.window_results["rule_flagged"],
        ml_preds=result.window_results["ml_flagged"],
        ml_scores=result.window_results["ml_anomaly_score"],
        hybrid_preds=result.window_results["hybrid_flagged"],
        hybrid_scores=result.window_results["hybrid_risk_score"],
    )
    print(comp.to_string(index=False))
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    events_df, stats = _load_events(Path(args.input))
    features_df = extract_window_features(
        events_df, window_minutes=cfg.feature_engineering.window_minutes
    )
    if features_df.empty:
        incidents = []
        summary = {"total_incidents": 0, "critical_incidents": 0}
    else:
        detector = AnomalyDetector(
            contamination=cfg.ml.contamination,
            n_estimators=cfg.ml.n_estimators,
            random_state=cfg.ml.random_state,
        ).fit(features_df)
        ml_preds = detector.predict(features_df)
        res = HybridAnalyzer(cfg).analyze(features_df, ml_preds)
        incidents = res.incidents
        summary = res.summary

    fmt = args.format.lower()
    out_path = Path(args.output) if args.output else Path(f"reports/report.{fmt}")
    if fmt == "csv":
        export_incidents_csv(incidents, out_path)
    elif fmt == "json":
        export_incidents_json(incidents, summary, out_path)
    elif fmt == "html":
        export_html_report(incidents, summary, stats.to_dict(), out_path)
    else:
        print(f"Unsupported format: {fmt}", file=sys.stderr)
        return 1
    print(f"Report exported to {out_path}")
    return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:
    from logsentinel.dashboard.app import launch_dashboard

    launch_dashboard(
        host=args.host,
        port=args.port,
        share=False,
        config_path=args.config,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel AI — Intelligent Linux Log Analysis and Security Incident Detection",
    )
    parser.add_argument("--version", action="version", version=f"logsentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate synthetic SSH, Nginx, and system logs")
    p_gen.add_argument("--events", type=int, default=2000, help="Approximate total events")
    p_gen.add_argument("--output-dir", default="datasets/raw", help="Output directory")
    p_gen.add_argument("--seed", type=int, default=42, help="Random seed")
    p_gen.add_argument("--anomaly-ratio", type=float, default=0.14, help="Target anomaly ratio")
    p_gen.set_defaults(func=_cmd_generate)

    p_train = sub.add_parser("train", help="Train Isolation Forest anomaly detection model")
    p_train.add_argument("--input", default="datasets/raw", help="Input log file or directory")
    p_train.add_argument("--output", default="models/isolation_forest.joblib", help="Model path")
    p_train.add_argument("--config", default=None, help="Path to detection YAML config")
    p_train.set_defaults(func=_cmd_train)

    p_ana = sub.add_parser("analyze", help="Parse logs, detect incidents, and export reports")
    p_ana.add_argument("--input", required=True, help="Input log file or directory")
    p_ana.add_argument("--log-type", default="auto", choices=["auto", "ssh", "nginx", "system"])
    p_ana.add_argument(
        "--model", default="models/isolation_forest.joblib", help="Trained model path"
    )
    p_ana.add_argument("--config", default=None, help="Path to detection YAML config")
    p_ana.add_argument("--output-dir", default="reports", help="Directory for exported reports")
    p_ana.set_defaults(func=_cmd_analyze)

    p_eval = sub.add_parser(
        "evaluate", help="Evaluate Rule, ML, and Hybrid detectors against labels"
    )
    p_eval.add_argument("--input", default="datasets/raw", help="Input log directory")
    p_eval.add_argument(
        "--labels", default="datasets/raw/labels.csv", help="Ground-truth labels CSV"
    )
    p_eval.add_argument(
        "--model", default="models/isolation_forest.joblib", help="Trained model path"
    )
    p_eval.add_argument("--config", default=None, help="Path to detection YAML config")
    p_eval.set_defaults(func=_cmd_evaluate)

    p_rep = sub.add_parser("report", help="Export an incident report (html, csv, json)")
    p_rep.add_argument("--format", default="html", choices=["html", "csv", "json"])
    p_rep.add_argument("--input", default="datasets/raw", help="Input log file or directory")
    p_rep.add_argument("--output", default=None, help="Output file path")
    p_rep.add_argument("--config", default=None, help="Path to detection YAML config")
    p_rep.set_defaults(func=_cmd_report)

    p_dash = sub.add_parser("dashboard", help="Launch the Gradio web dashboard locally")
    p_dash.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_dash.add_argument("--port", type=int, default=7860, help="Bind port (default 7860)")
    p_dash.add_argument("--config", default=None, help="Path to detection YAML config")
    p_dash.set_defaults(func=_cmd_dashboard)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Invalid argument or configuration: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
