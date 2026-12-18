"""End-to-end integration tests for CLI and full pipeline."""

from __future__ import annotations

from logsentinel.cli import main as cli_main


def test_cli_end_to_end_pipeline(tmp_path):
    raw_dir = tmp_path / "raw"
    model_path = tmp_path / "model.joblib"
    reports_dir = tmp_path / "reports"
    single_report = tmp_path / "custom_report.html"

    assert (
        cli_main(["generate", "--events", "400", "--output-dir", str(raw_dir), "--seed", "99"]) == 0
    )
    assert (raw_dir / "auth.log").exists()
    assert (raw_dir / "nginx.log").exists()
    assert (raw_dir / "syslog.log").exists()
    assert (raw_dir / "labels.csv").exists()

    assert cli_main(["train", "--input", str(raw_dir), "--output", str(model_path)]) == 0
    assert model_path.exists()

    assert (
        cli_main(
            [
                "evaluate",
                "--input",
                str(raw_dir),
                "--labels",
                str(raw_dir / "labels.csv"),
                "--model",
                str(model_path),
            ]
        )
        == 0
    )

    assert (
        cli_main(
            [
                "analyze",
                "--input",
                str(raw_dir),
                "--model",
                str(model_path),
                "--output-dir",
                str(reports_dir),
            ]
        )
        == 0
    )
    assert (reports_dir / "incidents.csv").exists()
    assert (reports_dir / "incidents.json").exists()
    assert (reports_dir / "incident_report.html").exists()

    assert (
        cli_main(
            [
                "report",
                "--format",
                "html",
                "--input",
                str(raw_dir),
                "--output",
                str(single_report),
            ]
        )
        == 0
    )
    assert single_report.exists()


def test_cli_missing_input_returns_nonzero(tmp_path):
    code = cli_main(["analyze", "--input", str(tmp_path / "does_not_exist.log")])
    assert code != 0


def test_dashboard_initializes_cleanly():
    from logsentinel.dashboard.app import create_dashboard

    demo = create_dashboard()
    assert demo is not None
