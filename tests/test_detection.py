"""Tests for heuristic security detection algorithms."""

from __future__ import annotations

import pytest

from logwatch.database import Database
from logwatch.detection import (
    classify_request_path,
    detect_high_error_rate_ips,
    detect_repeated_failed_ssh,
    detect_suspicious_http_requests,
)
from logwatch.parser import NginxAccessRecord, SshEventRecord


def test_detect_repeated_failed_ssh_within_window(db: Database) -> None:
    records = [
        SshEventRecord(
            timestamp=f"2026-03-14T08:0{i}:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.200",
            username="root",
            event_type="failed_password",
            failure_reason="wrong password",
            raw_log=f"burst-{i}",
        )
        for i in range(6)
    ]
    # Spread-out attempts from another IP should NOT trigger inside 10-minute window.
    spread = [
        SshEventRecord(
            timestamp=f"2026-03-14T0{i}:00:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="192.0.2.50",
            username="bob",
            event_type="failed_password",
            failure_reason="wrong password",
            raw_log=f"spread-{i}",
        )
        for i in range(1, 7)
    ]
    db.insert_ssh_events(records + spread)

    alerts = detect_repeated_failed_ssh(db, failed_threshold=5, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0].source_ip == "198.51.100.200"
    assert alerts[0].attempts_in_window == 6


def test_detect_high_error_rate_ips(db: Database) -> None:
    noisy = [
        NginxAccessRecord(
            timestamp=f"2026-03-14T10:00:{i:02d}",
            source_ip="203.0.113.250",
            method="GET",
            request_path=f"/missing-{i}",
            status_code=404 if i < 7 else 500 if i < 8 else 200,
            response_size=200,
            user_agent="scanner",
            referer=None,
            raw_log=f"noisy-{i}",
        )
        for i in range(10)
    ]
    healthy = [
        NginxAccessRecord(
            timestamp=f"2026-03-14T10:01:{i:02d}",
            source_ip="10.0.0.10",
            method="GET",
            request_path="/",
            status_code=200,
            response_size=1024,
            user_agent="browser",
            referer=None,
            raw_log=f"healthy-{i}",
        )
        for i in range(10)
    ]
    db.insert_nginx_access(noisy + healthy)

    alerts = detect_high_error_rate_ips(db, error_rate_threshold=0.5, min_requests=5)
    assert len(alerts) == 1
    assert alerts[0].source_ip == "203.0.113.250"
    assert alerts[0].status_4xx == 7
    assert alerts[0].status_5xx == 1
    assert alerts[0].error_rate == pytest.approx(0.8)


def test_detect_suspicious_http_requests(db: Database) -> None:
    samples = [
        ("GET", "/../../etc/passwd", "path_traversal"),
        ("GET", "/.env", "sensitive_path"),
        ("GET", "/items?id=1%20UNION%20SELECT%201,2", "sql_injection"),
        ("GET", "/search?q=<script>alert(1)</script>", "script_injection"),
        ("MALFORMED", "BAD_REQUEST", "malformed_request"),
        ("GET", "/normal/page", None),
    ]
    records = [
        NginxAccessRecord(
            timestamp=f"2026-03-14T12:00:0{idx}",
            source_ip="198.51.100.240",
            method=method,
            request_path=path,
            status_code=400,
            response_size=100,
            user_agent="test",
            referer=None,
            raw_log=f"susp-{idx}",
        )
        for idx, (method, path, _) in enumerate(samples)
    ]
    db.insert_nginx_access(records)

    findings = detect_suspicious_http_requests(db)
    assert len(findings) == 5
    all_cats = {cat for f in findings for cat in f.categories}
    assert {"path_traversal", "sensitive_path", "sql_injection", "script_injection", "malformed_request"}.issubset(
        all_cats
    )
    assert classify_request_path("GET", "/api/v1/health") == []


def test_detection_invalid_threshold_validation(db: Database) -> None:
    with pytest.raises(ValueError):
        detect_repeated_failed_ssh(db, failed_threshold=0)
    with pytest.raises(ValueError):
        detect_high_error_rate_ips(db, error_rate_threshold=1.5)


def test_ssh_detection_ignores_successful_logins(db: Database) -> None:
    accepted = [
        SshEventRecord(
            timestamp=f"2026-03-14T08:0{i}:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="10.0.0.99",
            username="deploy",
            event_type="accepted_publickey" if i % 2 == 0 else "accepted_password",
            failure_reason=None,
            raw_log=f"ok-{i}",
        )
        for i in range(10)
    ]
    db.insert_ssh_events(accepted)
    assert detect_repeated_failed_ssh(db, failed_threshold=3, window_minutes=10) == []


def test_suspicious_http_avoids_benign_double_hyphen_false_positives() -> None:
    benign_paths = [
        "/blog/hello--world",
        "/products/usb-c--cable",
        "/docs/getting-started",
        "/api/v1/users/123?sort=asc",
    ]
    for path in benign_paths:
        assert classify_request_path("GET", path) == [], f"False positive on {path}"

    assert "sql_injection" in classify_request_path("GET", "/items?id=1' -- ")
    assert "sql_injection" in classify_request_path("GET", "/items?id=1 UNION ALL SELECT 1,2")


def test_ssh_detection_collapses_paired_invalid_user_and_failed_password(db: Database) -> None:
    # 3 real login attempts for nonexistent users, each emitting 2 log lines
    # (Invalid user + Failed password for invalid user) with the same PID within 2s.
    paired_records: list[SshEventRecord] = []
    for attempt in range(3):
        pid = 4000 + attempt
        minute = attempt * 2
        paired_records.append(
            SshEventRecord(
                timestamp=f"2026-03-14T08:0{minute}:10",
                hostname="web-01",
                process_name="sshd",
                source_ip="198.51.100.77",
                username="oracle",
                event_type="invalid_user",
                failure_reason="invalid user",
                raw_log=f"Mar 14 08:0{minute}:10 web-01 sshd[{pid}]: Invalid user oracle from 198.51.100.77 port 5000{attempt}",
            )
        )
        paired_records.append(
            SshEventRecord(
                timestamp=f"2026-03-14T08:0{minute}:12",
                hostname="web-01",
                process_name="sshd",
                source_ip="198.51.100.77",
                username="oracle",
                event_type="failed_password",
                failure_reason="invalid user and wrong password",
                raw_log=f"Mar 14 08:0{minute}:12 web-01 sshd[{pid}]: Failed password for invalid user oracle from 198.51.100.77 port 5000{attempt} ssh2",
            )
        )

    db.insert_ssh_events(paired_records)
    # All 6 raw events remain stored in SQLite (no data loss).
    assert db.fetch_table_counts()["ssh_events"] == 6

    # With threshold=4, 3 logical attempts MUST NOT alert (would have been 6 before fix).
    assert detect_repeated_failed_ssh(db, failed_threshold=4, window_minutes=10) == []

    # With threshold=3, it alerts with attempts_in_window == 3 (exact logical count).
    alerts = detect_repeated_failed_ssh(db, failed_threshold=3, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0].attempts_in_window == 3


def test_ssh_detection_does_not_collapse_distinct_pids_or_repeated_wrong_passwords(
    db: Database,
) -> None:
    records = [
        # Two separate wrong-password attempts for valid user 'admin' 1s apart -> 2 attempts.
        SshEventRecord(
            timestamp="2026-03-14T09:00:01",
            hostname="web-01",
            process_name="sshd",
            source_ip="203.0.113.88",
            username="admin",
            event_type="failed_password",
            failure_reason="wrong password",
            raw_log="Mar 14 09:00:01 web-01 sshd[5001]: Failed password for admin from 203.0.113.88 port 41001 ssh2",
        ),
        SshEventRecord(
            timestamp="2026-03-14T09:00:02",
            hostname="web-01",
            process_name="sshd",
            source_ip="203.0.113.88",
            username="admin",
            event_type="failed_password",
            failure_reason="wrong password",
            raw_log="Mar 14 09:00:02 web-01 sshd[5001]: Failed password for admin from 203.0.113.88 port 41001 ssh2",
        ),
        # Different PIDs for invalid_user vs failed_password -> distinct attempts (2 more).
        SshEventRecord(
            timestamp="2026-03-14T09:00:05",
            hostname="web-01",
            process_name="sshd",
            source_ip="203.0.113.88",
            username="ghost",
            event_type="invalid_user",
            failure_reason="invalid user",
            raw_log="Mar 14 09:00:05 web-01 sshd[5002]: Invalid user ghost from 203.0.113.88 port 41002",
        ),
        SshEventRecord(
            timestamp="2026-03-14T09:00:06",
            hostname="web-01",
            process_name="sshd",
            source_ip="203.0.113.88",
            username="ghost",
            event_type="failed_password",
            failure_reason="invalid user and wrong password",
            raw_log="Mar 14 09:00:06 web-01 sshd[5099]: Failed password for invalid user ghost from 203.0.113.88 port 41099 ssh2",
        ),
    ]
    db.insert_ssh_events(records)
    alerts = detect_repeated_failed_ssh(db, failed_threshold=4, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0].attempts_in_window == 4


def test_ssh_paired_same_second_and_window_boundary(db: Database) -> None:
    records = [
        # Reverse insertion order at the exact same second -> still collapses to 1 attempt.
        SshEventRecord(
            timestamp="2026-03-14T10:00:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="oracle",
            event_type="failed_password",
            failure_reason="invalid user and wrong password",
            raw_log="Mar 14 10:00:00 web-01 sshd[6001]: Failed password for invalid user oracle from 198.51.100.123 port 40001 ssh2",
        ),
        SshEventRecord(
            timestamp="2026-03-14T10:00:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="oracle",
            event_type="invalid_user",
            failure_reason="invalid user",
            raw_log="Mar 14 10:00:00 web-01 sshd[6001]: Invalid user oracle from 198.51.100.123 port 40001",
        ),
        # 6 seconds apart (> 5s pair window) -> NOT collapsed (2 attempts).
        SshEventRecord(
            timestamp="2026-03-14T10:01:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="postgres",
            event_type="invalid_user",
            failure_reason="invalid user",
            raw_log="Mar 14 10:01:00 web-01 sshd[6002]: Invalid user postgres from 198.51.100.123 port 40002",
        ),
        SshEventRecord(
            timestamp="2026-03-14T10:01:06",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="postgres",
            event_type="failed_password",
            failure_reason="invalid user and wrong password",
            raw_log="Mar 14 10:01:06 web-01 sshd[6002]: Failed password for invalid user postgres from 198.51.100.123 port 40002 ssh2",
        ),
        # Different hostnames -> NOT collapsed (2 attempts).
        SshEventRecord(
            timestamp="2026-03-14T10:02:00",
            hostname="web-01",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="mysql",
            event_type="invalid_user",
            failure_reason="invalid user",
            raw_log="Mar 14 10:02:00 web-01 sshd[6003]: Invalid user mysql from 198.51.100.123 port 40003",
        ),
        SshEventRecord(
            timestamp="2026-03-14T10:02:01",
            hostname="web-02",
            process_name="sshd",
            source_ip="198.51.100.123",
            username="mysql",
            event_type="failed_password",
            failure_reason="invalid user and wrong password",
            raw_log="Mar 14 10:02:01 web-02 sshd[6003]: Failed password for invalid user mysql from 198.51.100.123 port 40003 ssh2",
        ),
    ]
    db.insert_ssh_events(records)
    # 1 (collapsed pair) + 2 (6s gap) + 2 (different hosts) = 5 logical attempts.
    alerts = detect_repeated_failed_ssh(db, failed_threshold=5, window_minutes=10)
    assert len(alerts) == 1
    assert alerts[0].attempts_in_window == 5


def test_double_encoded_traversal_and_quoted_sqli() -> None:
    assert "path_traversal" in classify_request_path("GET", "/files?name=%252e%252e%252fetc/passwd")
    assert "sql_injection" in classify_request_path("GET", "/login?user=admin' OR '1'='1")
    assert "sql_injection" in classify_request_path("GET", '/login?user=admin" OR "1"="1')
    assert classify_request_path("GET", "/blog/hello--world") == []



