"""Command-line interface for LogWatch."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from logwatch.config import LogWatchConfig, configure_logging
from logwatch.database import Database
from logwatch.detection import run_analysis
from logwatch.ingestion import ingest_files
from logwatch.reports import generate_csv_report, generate_markdown_report
from logwatch.sample_data import generate_sample_logs


def build_parser(config: LogWatchConfig) -> argparse.ArgumentParser:
    """Construct the top-level argparse parser with all LogWatch subcommands."""
    parser = argparse.ArgumentParser(
        prog="logwatch",
        description="LogWatch: Server log parser, SQLite store, detector, and reporter.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=config.db_path,
        help=f"Path to SQLite database (default: {config.db_path})",
    )
    parser.add_argument(
        "--log-level",
        default=config.log_level,
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity level.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Initialize SQLite database tables and indexes.")

    ingest_cmd = subparsers.add_parser(
        "ingest", help="Ingest one or more OpenSSH or Nginx log files into SQLite."
    )
    ingest_cmd.add_argument(
        "--file",
        dest="files",
        action="append",
        required=True,
        type=Path,
        help="Path to log file to ingest. May be provided multiple times.",
    )
    ingest_cmd.add_argument(
        "--type",
        dest="log_type",
        choices=["ssh", "nginx-access", "nginx-error", "auto"],
        default="auto",
        help="Log format type (default: auto).",
    )
    ingest_cmd.add_argument(
        "--year",
        type=int,
        default=config.default_year,
        help=f"Default year for classic BSD syslog timestamps (default: {config.default_year}).",
    )
    ingest_cmd.add_argument(
        "--force",
        action="store_true",
        help="Re-ingest files even if an identical file hash already completed ingestion.",
    )

    analyze_cmd = subparsers.add_parser(
        "analyze", help="Run heuristic security detections and print a summary."
    )
    _add_threshold_args(analyze_cmd, config)

    report_cmd = subparsers.add_parser(
        "report", help="Generate a Markdown or CSV security analysis report."
    )
    report_cmd.add_argument(
        "--format",
        dest="report_format",
        choices=["markdown", "csv"],
        required=True,
        help="Output report format.",
    )
    report_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path. Defaults to reports/logwatch_report_<ts>.<ext>.",
    )
    _add_threshold_args(report_cmd, config)

    subparsers.add_parser("stats", help="Display SQLite record counts and basic summaries.")

    sample_cmd = subparsers.add_parser(
        "generate-sample",
        help="Generate reproducible synthetic sample logs (50,500 entries by default).",
    )
    sample_cmd.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/sample"),
        help="Directory to write sample log files (default: data/sample).",
    )
    sample_cmd.add_argument("--ssh-count", type=int, default=12000)
    sample_cmd.add_argument("--access-count", type=int, default=36000)
    sample_cmd.add_argument("--error-count", type=int, default=2500)
    sample_cmd.add_argument("--seed", type=int, default=42)

    return parser


def _add_threshold_args(cmd: argparse.ArgumentParser, config: LogWatchConfig) -> None:
    cmd.add_argument(
        "--failed-threshold",
        type=int,
        default=config.failed_threshold,
        help=f"Repeated failed SSH attempt threshold (default: {config.failed_threshold}).",
    )
    cmd.add_argument(
        "--window-minutes",
        type=int,
        default=config.window_minutes,
        help=f"Sliding time window in minutes for failed SSH logins (default: {config.window_minutes}).",
    )
    cmd.add_argument(
        "--error-rate-threshold",
        type=float,
        default=config.error_rate_threshold,
        help=f"HTTP 4xx/5xx error-rate threshold between 0.0 and 1.0 (default: {config.error_rate_threshold}).",
    )
    cmd.add_argument(
        "--min-requests",
        type=int,
        default=config.min_requests,
        help=f"Minimum HTTP requests required before evaluating error rate (default: {config.min_requests}).",
    )


def _validate_thresholds(args: argparse.Namespace) -> None:
    if args.failed_threshold < 1:
        raise ValueError("--failed-threshold must be >= 1.")
    if args.window_minutes < 1:
        raise ValueError("--window-minutes must be >= 1.")
    if not (0.0 <= args.error_rate_threshold <= 1.0):
        raise ValueError("--error-rate-threshold must be between 0.0 and 1.0.")
    if args.min_requests < 1:
        raise ValueError("--min-requests must be >= 1.")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    try:
        config = LogWatchConfig.from_env()
        parser = build_parser(config)
        args = parser.parse_args(argv)
        configure_logging(args.log_level)

        if args.command == "generate-sample":
            paths = generate_sample_logs(
                args.output_dir,
                ssh_count=args.ssh_count,
                access_count=args.access_count,
                error_count=args.error_count,
                seed=args.seed,
            )
            total = args.ssh_count + args.access_count + args.error_count
            print(f"Generated {total} synthetic log entries in {args.output_dir}:")
            for name, p in paths.items():
                print(f"  - {name}: {p}")
            return 0

        with Database(args.db) as db:
            db.init_schema()

            if args.command == "init-db":
                indexes = db.list_indexes()
                print(f"Initialized database at {args.db} with {len(indexes)} indexes.")
                return 0

            if args.command == "ingest":
                summaries = ingest_files(
                    db,
                    args.files,
                    log_type=args.log_type,
                    default_year=args.year,
                    batch_size=config.batch_size,
                    force=args.force,
                )
                for summary in summaries:
                    if summary.already_ingested:
                        print(
                            f"[{summary.log_type}] {summary.file_path}: "
                            f"skipped (already ingested in run #{summary.run_id}; use --force to re-ingest)"
                        )
                    else:
                        print(
                            f"[{summary.log_type}] {summary.file_path}: "
                            f"run=#{summary.run_id}, read={summary.lines_read}, "
                            f"inserted={summary.inserted}, parse_errors={summary.parse_errors}, "
                            f"skipped={summary.skipped_blank}, resumed_from={summary.resumed_from_line}"
                        )
                return 0

            if args.command == "stats":
                counts = db.fetch_table_counts()
                ssh = db.fetch_ssh_summary()
                print(f"Database: {args.db}")
                for table, count in counts.items():
                    print(f"  {table}: {count}")
                print(
                    f"SSH breakdown: total={ssh['total']}, failed={ssh['failed']}, "
                    f"invalid_user={ssh['invalid_user']}, successful={ssh['successful']}"
                )
                return 0

            if args.command == "analyze":
                _validate_thresholds(args)
                results = run_analysis(
                    db,
                    failed_threshold=args.failed_threshold,
                    window_minutes=args.window_minutes,
                    error_rate_threshold=args.error_rate_threshold,
                    min_requests=args.min_requests,
                )
                print("LogWatch Heuristic Security Analysis")
                print("------------------------------------")
                print(
                    f"SSH events: total={results.ssh_summary['total']}, "
                    f"failed={results.ssh_summary['failed']}, "
                    f"successful={results.ssh_summary['successful']}"
                )
                print(
                    f"Repeated failed SSH alerts (>={results.failed_threshold} in "
                    f"{results.window_minutes}m): {len(results.repeated_failed_ssh_alerts)}"
                )
                for alert in results.repeated_failed_ssh_alerts[:10]:
                    print(
                        f"  - {alert.source_ip}: {alert.attempts_in_window} attempts "
                        f"({alert.first_seen} .. {alert.last_seen})"
                    )
                print(
                    f"High HTTP error-rate IPs (>={results.error_rate_threshold:.0%}, "
                    f"min {results.min_requests} req): {len(results.high_error_rate_alerts)}"
                )
                for alert in results.high_error_rate_alerts[:10]:
                    print(
                        f"  - {alert.source_ip}: {alert.error_rate:.1%} "
                        f"({alert.error_count}/{alert.total_requests}; "
                        f"4xx={alert.status_4xx}, 5xx={alert.status_5xx})"
                    )
                print(f"Suspicious HTTP requests flagged: {len(results.suspicious_requests)}")
                print(f"Parse errors recorded: {results.parse_error_summary['total']}")
                return 0

            if args.command == "report":
                _validate_thresholds(args)
                results = run_analysis(
                    db,
                    failed_threshold=args.failed_threshold,
                    window_minutes=args.window_minutes,
                    error_rate_threshold=args.error_rate_threshold,
                    min_requests=args.min_requests,
                )
                ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                if args.output is not None:
                    out_path = args.output
                elif args.report_format == "markdown":
                    out_path = config.reports_dir / f"logwatch_report_{ts_slug}.md"
                else:
                    out_path = config.reports_dir / f"logwatch_report_{ts_slug}.csv"

                if args.report_format == "markdown":
                    saved = generate_markdown_report(results, out_path, db_path=str(args.db))
                else:
                    saved = generate_csv_report(results, out_path, db_path=str(args.db))
                print(f"Generated {args.report_format} report: {saved}")
                return 0

        return 1
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - defensive top-level handler
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
