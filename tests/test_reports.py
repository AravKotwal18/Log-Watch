"""Tests for Markdown and CSV report generation and CLI execution."""

from __future__ import annotations

import csv
from pathlib import Path

from logwatch.cli import main as cli_main
from logwatch.database import Database
from logwatch.detection import run_analysis
from logwatch.parser import NginxAccessRecord, SshEventRecord
from logwatch.reports import generate_csv_report, generate_markdown_report


def _seed_db(db: Database) -> None:
    db.insert_ssh_events(
        [
            SshEventRecord(
                timestamp=f"2026-03-14T08:0{i}:00",
                hostname="web-01",
                process_name="sshd",
                source_ip="198.51.100.200",
                username="root",
                event_type="failed_password",
                failure_reason="wrong password",
                raw_log=f"ssh-fail-{i}",
            )
            for i in range(5)
        ]
        + [
            SshEventRecord(
                timestamp="2026-03-14T08:10:00",
                hostname="web-01",
                process_name="sshd",
                source_ip="10.0.0.5",
                username="alice",
                event_type="accepted_publickey",
                failure_reason=None,
                raw_log="ssh-ok-1",
            )
        ]
    )
    db.insert_nginx_access(
        [
            NginxAccessRecord(
                timestamp=f"2026-03-14T09:00:{i:02d}",
                source_ip="203.0.113.250",
                method="GET",
                request_path="/.env" if i == 0 else "/not-found",
                status_code=404,
                response_size=250,
                user_agent="scanner",
                referer=None,
                raw_log=f"http-{i}",
            )
            for i in range(10)
        ]
    )
    db.insert_parse_errors([("auth.log", 99, "bad line", "unexpected format")])


def test_generate_markdown_report(db: Database, tmp_path: Path) -> None:
    _seed_db(db)
    results = run_analysis(db, failed_threshold=5, window_minutes=10, error_rate_threshold=0.5, min_requests=5)
    out = generate_markdown_report(results, tmp_path / "report.md", db_path="test.db")
    content = out.read_text(encoding="utf-8")
    assert "# LogWatch Security Analysis Report" in content
    assert "Report Metadata" in content
    assert "198.51.100.200" in content
    assert "203.0.113.250" in content
    assert "/.env" in content
    assert "heuristic indicators" in content
    assert "Total Parse Errors:** 1" in content


def test_generate_csv_report(db: Database, tmp_path: Path) -> None:
    _seed_db(db)
    results = run_analysis(db, failed_threshold=5, window_minutes=10, error_rate_threshold=0.5, min_requests=5)
    out = generate_csv_report(results, tmp_path / "report.csv", db_path="test.db")
    with out.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == ["section", "key", "value", "extra_1", "extra_2", "extra_3"]
    sections = {row[0] for row in rows[1:]}
    assert {"metadata", "ssh_summary", "ssh_brute_force_alert", "http_status", "high_error_rate_ip", "suspicious_request", "parse_errors"}.issubset(
        sections
    )


def test_cli_end_to_end_workflow(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"
    sample_dir = tmp_path / "samples"
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "generate-sample",
                "--output-dir",
                str(sample_dir),
                "--ssh-count",
                "40",
                "--access-count",
                "60",
                "--error-count",
                "10",
                "--seed",
                "7",
            ]
        )
        == 0
    )
    assert cli_main(["--db", str(db_path), "init-db"]) == 0
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "ingest",
                "--file",
                str(sample_dir / "auth.log"),
                "--type",
                "ssh",
            ]
        )
        == 0
    )
    assert cli_main(["--db", str(db_path), "stats"]) == 0
    assert cli_main(["--db", str(db_path), "analyze", "--failed-threshold", "3"]) == 0
    report_path = tmp_path / "cli_report.md"
    assert (
        cli_main(
            [
                "--db",
                str(db_path),
                "report",
                "--format",
                "markdown",
                "--output",
                str(report_path),
            ]
        )
        == 0
    )
    assert report_path.is_file()
