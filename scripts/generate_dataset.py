"""Standalone script to generate synthetic datasets for LogSentinel AI."""

from __future__ import annotations

import argparse

from logsentinel.utils.synthetic_generator import generate_synthetic_logs


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic Linux log datasets.")
    parser.add_argument("--output-dir", default="datasets/raw", help="Target output directory")
    parser.add_argument("--events", type=int, default=2000, help="Approximate total events")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    parser.add_argument("--anomaly-ratio", type=float, default=0.14, help="Target anomaly ratio")
    args = parser.parse_args()

    summary = generate_synthetic_logs(
        output_dir=args.output_dir,
        total_events=args.events,
        seed=args.seed,
        anomaly_ratio=args.anomaly_ratio,
    )
    print(
        f"Generated {summary.total_events} events "
        f"(SSH={summary.ssh_events}, Nginx={summary.nginx_events}, System={summary.system_events}, "
        f"Anomalous={summary.anomalous_events}) in {summary.output_dir}"
    )


if __name__ == "__main__":
    main()
