"""Markdown and CSV report generators for LogWatch."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

from logwatch import __version__
from logwatch.detection import AnalysisResults


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_markdown_report(
    results: AnalysisResults,
    output_path: Path | str,
    *,
    db_path: str | None = None,
) -> Path:
    """Write a comprehensive Markdown analysis report to output_path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    generated_at = _utc_now_iso()

    lines: list[str] = [
        "# LogWatch Security Analysis Report",
        "",
        "## Report Metadata",
        "",
        f"- **Generated At (UTC):** {generated_at}",
        f"- **LogWatch Version:** {__version__}",
    ]
    if db_path:
        lines.append(f"- **Database Path:** `{db_path}`")
    lines.extend(
        [
            f"- **SSH Failed Threshold:** {results.failed_threshold} attempts / {results.window_minutes} minutes",
            f"- **HTTP Error-Rate Threshold:** {results.error_rate_threshold:.0%} (min {results.min_requests} requests)",
            "",
            "> **Note:** All detections below are heuristic indicators based on log patterns and configured thresholds. They are not proof of malicious activity.",
            "",
            "## SSH Authentication Summary",
            "",
            f"- **Total SSH Events:** {results.ssh_summary.get('total', 0)}",
            f"- **Failed Login Attempts:** {results.ssh_summary.get('failed', 0)}",
            f"- **Invalid User Events:** {results.ssh_summary.get('invalid_user', 0)}",
            f"- **Successful Logins:** {results.ssh_summary.get('successful', 0)}",
            "",
            "### Most Active SSH Source IPs",
            "",
        ]
    )

    if results.top_ssh_ips:
        lines.extend(["| Source IP | Events |", "| --- | ---: |"])
        for row in results.top_ssh_ips:
            lines.append(f"| `{row['source_ip']}` | {row['event_count']} |")
    else:
        lines.append("_No SSH events recorded._")

    lines.extend(["", "### Repeated Failed SSH Login Alerts", ""])
    if results.repeated_failed_ssh_alerts:
        lines.extend(
            [
                "| Source IP | Peak Attempts in Window | Window (min) | First Seen | Last Seen | Targeted Users |",
                "| --- | ---: | ---: | --- | --- | --- |",
            ]
        )
        for alert in results.repeated_failed_ssh_alerts:
            users = ", ".join(alert.usernames[:8])
            if len(alert.usernames) > 8:
                users += f" (+{len(alert.usernames) - 8} more)"
            lines.append(
                f"| `{alert.source_ip}` | {alert.attempts_in_window} | {alert.window_minutes} | "
                f"{alert.first_seen} | {alert.last_seen} | `{users}` |"
            )
    else:
        lines.append("_No repeated failed SSH login alerts exceeded the configured threshold._")

    lines.extend(["", "## HTTP Access Summary", "", "### Most Active HTTP Source IPs", ""])
    if results.top_http_ips:
        lines.extend(["| Source IP | Requests |", "| --- | ---: |"])
        for row in results.top_http_ips:
            lines.append(f"| `{row['source_ip']}` | {row['request_count']} |")
    else:
        lines.append("_No Nginx access logs recorded._")

    lines.extend(["", "### HTTP Status Code Distribution", ""])
    if results.http_status_distribution:
        lines.extend(["| Status Code | Count |", "| ---: | ---: |"])
        for row in results.http_status_distribution:
            lines.append(f"| {row['status_code']} | {row['count']} |")
    else:
        lines.append("_No HTTP status codes recorded._")

    lines.extend(["", "### High HTTP Error-Rate IPs", ""])
    if results.high_error_rate_alerts:
        lines.extend(
            [
                "| Source IP | Total Requests | 4xx | 5xx | Error Count | Error Rate |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for alert in results.high_error_rate_alerts:
            lines.append(
                f"| `{alert.source_ip}` | {alert.total_requests} | {alert.status_4xx} | "
                f"{alert.status_5xx} | {alert.error_count} | {alert.error_rate:.1%} |"
            )
    else:
        lines.append("_No IPs exceeded the configured HTTP error-rate threshold._")

    lines.extend(["", "### Suspicious HTTP Request Findings", ""])
    if results.suspicious_requests:
        lines.extend(
            [
                "| Timestamp | Source IP | Method | Status | Categories | Path |",
                "| --- | --- | --- | ---: | --- | --- |",
            ]
        )
        for finding in results.suspicious_requests[:100]:
            cats = ", ".join(finding.categories)
            safe_path = finding.request_path.replace("|", "\\|")
            lines.append(
                f"| {finding.timestamp} | `{finding.source_ip}` | {finding.method} | "
                f"{finding.status_code} | {cats} | `{safe_path}` |"
            )
        if len(results.suspicious_requests) > 100:
            lines.append("")
            lines.append(
                f"_Showing first 100 of {len(results.suspicious_requests)} suspicious requests._"
            )
    else:
        lines.append("_No suspicious HTTP requests detected._")

    parse_total = int(results.parse_error_summary.get("total", 0))
    by_file = results.parse_error_summary.get("by_file", [])
    lines.extend(
        [
            "",
            "## Parsing Error Summary",
            "",
            f"- **Total Parse Errors:** {parse_total}",
            "",
        ]
    )
    if by_file:
        lines.extend(["| Filename | Errors |", "| --- | ---: |"])
        for row in by_file:
            lines.append(f"| `{row['filename']}` | {row['count']} |")
    else:
        lines.append("_No parsing errors recorded._")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def generate_csv_report(
    results: AnalysisResults,
    output_path: Path | str,
    *,
    db_path: str | None = None,
) -> Path:
    """Write a structured CSV report covering metadata, summaries, and findings."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    generated_at = _utc_now_iso()

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["section", "key", "value", "extra_1", "extra_2", "extra_3"])

        # Metadata
        writer.writerow(["metadata", "generated_at_utc", generated_at, "", "", ""])
        writer.writerow(["metadata", "logwatch_version", __version__, "", "", ""])
        if db_path:
            writer.writerow(["metadata", "db_path", db_path, "", "", ""])
        writer.writerow(
            [
                "metadata",
                "ssh_threshold",
                results.failed_threshold,
                f"window_minutes={results.window_minutes}",
                "",
                "",
            ]
        )
        writer.writerow(
            [
                "metadata",
                "http_error_rate_threshold",
                results.error_rate_threshold,
                f"min_requests={results.min_requests}",
                "",
                "",
            ]
        )

        # SSH summary
        for key, value in results.ssh_summary.items():
            writer.writerow(["ssh_summary", key, value, "", "", ""])

        for row in results.top_ssh_ips:
            writer.writerow(["top_ssh_ip", row["source_ip"], row["event_count"], "", "", ""])

        for alert in results.repeated_failed_ssh_alerts:
            writer.writerow(
                [
                    "ssh_brute_force_alert",
                    alert.source_ip,
                    alert.attempts_in_window,
                    f"window_min={alert.window_minutes}",
                    f"{alert.first_seen}..{alert.last_seen}",
                    ";".join(alert.usernames),
                ]
            )

        # HTTP summary
        for row in results.top_http_ips:
            writer.writerow(["top_http_ip", row["source_ip"], row["request_count"], "", "", ""])

        for row in results.http_status_distribution:
            writer.writerow(["http_status", row["status_code"], row["count"], "", "", ""])

        for alert in results.high_error_rate_alerts:
            writer.writerow(
                [
                    "high_error_rate_ip",
                    alert.source_ip,
                    f"{alert.error_rate:.4f}",
                    f"total={alert.total_requests}",
                    f"4xx={alert.status_4xx}",
                    f"5xx={alert.status_5xx}",
                ]
            )

        for finding in results.suspicious_requests:
            writer.writerow(
                [
                    "suspicious_request",
                    finding.source_ip,
                    finding.status_code,
                    finding.timestamp,
                    ",".join(finding.categories),
                    f"{finding.method} {finding.request_path}",
                ]
            )

        # Parse errors
        writer.writerow(
            ["parse_errors", "total", results.parse_error_summary.get("total", 0), "", "", ""]
        )
        for row in results.parse_error_summary.get("by_file", []):
            writer.writerow(["parse_error_by_file", row["filename"], row["count"], "", "", ""])

    return path
