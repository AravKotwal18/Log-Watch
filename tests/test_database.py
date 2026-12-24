"""Database schema, index, insertion, and ingestion-run tests."""

from __future__ import annotations

from logwatch.database import Database
from logwatch.parser import NginxAccessRecord, NginxErrorRecord, SshEventRecord


def test_database_indexes_created(db: Database) -> None:
    indexes = set(db.list_indexes())
    expected = {
        "idx_ingestion_runs_file_hash",
        "idx_ingestion_runs_status",
        "idx_ssh_events_source_ip",
        "idx_ssh_events_timestamp",
        "idx_ssh_events_event_type",
        "idx_nginx_access_source_ip",
        "idx_nginx_access_timestamp",
        "idx_nginx_access_status_code",
        "idx_nginx_errors_source_ip",
        "idx_nginx_errors_timestamp",
        "idx_nginx_errors_severity",
        "idx_parse_errors_filename",
    }
    assert expected.issubset(indexes)


def test_insert_preserves_identical_legitimate_ssh_events(db: Database) -> None:
    rec = SshEventRecord(
        timestamp="2026-03-14T08:15:23",
        hostname="web-01",
        process_name="sshd",
        source_ip="198.51.100.10",
        username="admin",
        event_type="failed_password",
        failure_reason="wrong password",
        raw_log="Mar 14 08:15:23 web-01 sshd[1234]: Failed password for admin from 198.51.100.10 port 51234 ssh2",
    )
    inserted = db.insert_ssh_events([rec, rec])
    assert inserted == 2

    counts = db.fetch_table_counts()
    assert counts["ssh_events"] == 2


def test_insert_nginx_access_errors_and_parse_errors(db: Database) -> None:
    access = NginxAccessRecord(
        timestamp="2026-03-14T10:15:30",
        source_ip="192.0.2.10",
        method="GET",
        request_path="/index.html",
        status_code=200,
        response_size=512,
        user_agent="pytest",
        referer=None,
        raw_log='192.0.2.10 - - [14/Mar/2026:10:15:30 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "pytest"',
    )
    err = NginxErrorRecord(
        timestamp="2026-03-14T11:00:00",
        severity="error",
        source_ip="192.0.2.10",
        message="timeout",
        raw_log="2026/03/14 11:00:00 [error] 1#0: *1 timeout, client: 192.0.2.10",
    )
    assert db.insert_nginx_access([access]) == 1
    assert db.insert_nginx_errors([err]) == 1
    assert db.insert_parse_errors([("auth.log", 5, "bad line", "parse failed")]) == 1

    counts = db.fetch_table_counts()
    assert counts["nginx_access"] == 1
    assert counts["nginx_errors"] == 1
    assert counts["parse_errors"] == 1


def test_query_plans_use_indexes(db: Database) -> None:
    plan_ssh = " ".join(
        db.explain_query_plan(
            "SELECT * FROM ssh_events WHERE source_ip = ?", ("198.51.100.10",)
        )
    )
    assert "idx_ssh_events_source_ip" in plan_ssh

    plan_status = " ".join(
        db.explain_query_plan(
            "SELECT * FROM nginx_access WHERE status_code = ?", (404,)
        )
    )
    assert "idx_nginx_access_status_code" in plan_status

    plan_run = " ".join(
        db.explain_query_plan(
            "SELECT * FROM ingestion_runs WHERE file_hash = ? AND log_type = ?",
            ("abc", "ssh"),
        )
    )
    assert "idx_ingestion_runs_file_hash" in plan_run
