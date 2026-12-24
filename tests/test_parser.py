"""Unit tests for OpenSSH and Nginx log parsers."""

from __future__ import annotations

import pytest

from logwatch.parser import (
    LogParseError,
    detect_log_type,
    parse_nginx_access_line,
    parse_nginx_error_line,
    parse_ssh_line,
)


def test_parse_ssh_failed_password() -> None:
    line = "Mar 14 08:15:23 web-01 sshd[1234]: Failed password for admin from 198.51.100.10 port 51234 ssh2"
    record = parse_ssh_line(line, default_year=2026)
    assert record.timestamp == "2026-03-14T08:15:23"
    assert record.hostname == "web-01"
    assert record.process_name == "sshd"
    assert record.source_ip == "198.51.100.10"
    assert record.username == "admin"
    assert record.event_type == "failed_password"
    assert record.failure_reason == "wrong password"


def test_parse_ssh_failed_password_invalid_user() -> None:
    line = "Mar 14 08:16:00 web-01 sshd[1235]: Failed password for invalid user oracle from 203.0.113.55 port 44123 ssh2"
    record = parse_ssh_line(line, default_year=2026)
    assert record.event_type == "failed_password"
    assert record.username == "oracle"
    assert record.source_ip == "203.0.113.55"
    assert record.failure_reason == "invalid user and wrong password"


def test_parse_ssh_invalid_user() -> None:
    line = "Mar 14 08:16:10 app-01 sshd[2222]: Invalid user testuser from 192.0.2.99 port 50001"
    record = parse_ssh_line(line, default_year=2026)
    assert record.event_type == "invalid_user"
    assert record.username == "testuser"
    assert record.source_ip == "192.0.2.99"
    assert record.failure_reason == "invalid user"


def test_parse_ssh_accepted_publickey_and_password() -> None:
    pk_line = (
        "2026-03-14T09:00:05Z web-02 sshd[900]: Accepted publickey for deploy "
        "from 10.0.1.15 port 41000 ssh2: ED25519 SHA256:abcdef123456"
    )
    pk_rec = parse_ssh_line(pk_line)
    assert pk_rec.timestamp == "2026-03-14T09:00:05"
    assert pk_rec.event_type == "accepted_publickey"
    assert pk_rec.username == "deploy"
    assert pk_rec.failure_reason is None

    pw_line = "Mar 14 09:01:00 web-02 sshd[901]: Accepted password for alice from 10.0.1.22 port 41001 ssh2"
    pw_rec = parse_ssh_line(pw_line, default_year=2026)
    assert pw_rec.event_type == "accepted_password"
    assert pw_rec.username == "alice"
    assert pw_rec.failure_reason is None


def test_parse_ssh_invalid_lines() -> None:
    with pytest.raises(LogParseError):
        parse_ssh_line("")
    with pytest.raises(LogParseError):
        parse_ssh_line("Mar 14 08:15:23 web-01 sshd[1234]: Failed password for root from 999.999.1.1 port 22 ssh2")
    with pytest.raises(LogParseError):
        parse_ssh_line("not a syslog line at all")


def test_parse_nginx_access_valid_and_common_format() -> None:
    combined = (
        '192.0.2.10 - - [14/Mar/2026:10:15:30 +0000] "GET /api/v1/items?page=2 HTTP/1.1" '
        '200 1234 "https://example.test/" "Mozilla/5.0"'
    )
    rec = parse_nginx_access_line(combined)
    assert rec.source_ip == "192.0.2.10"
    assert rec.timestamp == "2026-03-14T10:15:30"
    assert rec.method == "GET"
    assert rec.request_path == "/api/v1/items?page=2"
    assert rec.status_code == 200
    assert rec.response_size == 1234
    assert rec.referer == "https://example.test/"
    assert rec.user_agent == "Mozilla/5.0"

    common = '10.0.0.5 - - [14/Mar/2026:10:16:00 +0000] "HEAD /health HTTP/1.1" 204 -'
    rec2 = parse_nginx_access_line(common)
    assert rec2.response_size == 0
    assert rec2.referer is None
    assert rec2.user_agent == "-"


def test_parse_nginx_access_malformed_request_and_bad_line() -> None:
    malformed_req = '203.0.113.50 - - [14/Mar/2026:10:20:00 +0000] "GARBAGE" 400 166 "-" "scanner/1.0"'
    rec = parse_nginx_access_line(malformed_req)
    assert rec.method == "MALFORMED"
    assert rec.request_path == "GARBAGE"

    with pytest.raises(LogParseError):
        parse_nginx_access_line("completely broken access log")
    with pytest.raises(LogParseError):
        parse_nginx_access_line('192.0.2.1 - - [14/Mar/2026:10:20:00 +0000] "GET / HTTP/1.1" 999 10 "-" "ua"')


def test_parse_nginx_error_valid_and_without_client_ip() -> None:
    with_ip = (
        '2026/03/14 11:00:12 [error] 1234#0: *567 connect() failed (111: Connection refused), '
        'client: 198.51.100.77, server: example.test, request: "GET / HTTP/1.1"'
    )
    rec = parse_nginx_error_line(with_ip)
    assert rec.timestamp == "2026-03-14T11:00:12"
    assert rec.severity == "error"
    assert rec.source_ip == "198.51.100.77"
    assert "Connection refused" in rec.message

    without_ip = "2026/03/14 11:01:00 [warn] 10#0: worker_connections are not enough"
    rec2 = parse_nginx_error_line(without_ip)
    assert rec2.severity == "warn"
    assert rec2.source_ip is None

    with pytest.raises(LogParseError):
        parse_nginx_error_line("2026/03/14 11:01:00 [bogus] 10#0: invalid severity")


def test_detect_log_type() -> None:
    assert (
        detect_log_type(
            ["# synthetic", "Mar 14 08:15:23 web-01 sshd[12]: Invalid user bob from 192.0.2.1 port 22"]
        )
        == "ssh"
    )
    assert (
        detect_log_type(
            ['192.0.2.1 - - [14/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "curl"']
        )
        == "nginx-access"
    )
    assert (
        detect_log_type(
            ["2026/03/14 10:00:00 [error] 123#0: *1 upstream timed out, client: 192.0.2.1"]
        )
        == "nginx-error"
    )
    with pytest.raises(LogParseError):
        detect_log_type(["unknown format line"])


def test_parse_ipv6_addresses_across_formats() -> None:
    ssh_v6 = (
        "Mar 14 08:20:00 web-01 sshd[300]: Failed password for root "
        "from 2001:0db8::0001 port 55555 ssh2"
    )
    ssh_rec = parse_ssh_line(ssh_v6, default_year=2026)
    assert ssh_rec.source_ip == "2001:db8::1"
    assert ssh_rec.raw_log == ssh_v6

    acc_v6 = (
        '2001:0db8:0000:0000::abcd - - [14/Mar/2026:10:15:30 +0000] '
        '"DELETE /api/v1/item/5 HTTP/2" 404 128 "-" "curl/8.4.0"'
    )
    acc_rec = parse_nginx_access_line(acc_v6)
    assert acc_rec.source_ip == "2001:db8::abcd"
    assert acc_rec.method == "DELETE"
    assert acc_rec.status_code == 404
    assert acc_rec.raw_log == acc_v6

    err_v6 = (
        "2026/03/14 11:05:00 [crit] 12#0: *9 SSL handshake failed, "
        "client: [2001:0db8::1]:44321, server: example.test"
    )
    err_rec = parse_nginx_error_line(err_v6)
    assert err_rec.source_ip == "2001:db8::1"
    assert err_rec.severity == "crit"


def test_parse_nginx_error_all_severities_and_ipv4_port() -> None:
    for sev in ("debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"):
        line = f"2026/03/14 11:10:00 [{sev}] 5#0: *2 sample msg, client: 192.0.2.42:54321"
        rec = parse_nginx_error_line(line)
        assert rec.severity == sev
        assert rec.source_ip == "192.0.2.42"
        assert rec.raw_log == line


def test_parse_malformed_timestamps_raise_log_parse_error() -> None:
    bad_ssh_bsd = "Mar 32 08:15:23 web-01 sshd[10]: Failed password for root from 192.0.2.1 port 22 ssh2"
    bad_ssh_iso = "2026-13-45T99:00:00Z web-01 sshd[10]: Failed password for root from 192.0.2.1 port 22 ssh2"
    bad_access = '192.0.2.1 - - [99/Bob/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "curl"'
    bad_error = "2026/02/30 25:99:99 [error] 1#0: *1 boom"

    for fn, line in (
        (parse_ssh_line, bad_ssh_bsd),
        (parse_ssh_line, bad_ssh_iso),
        (parse_nginx_access_line, bad_access),
        (parse_nginx_error_line, bad_error),
    ):
        with pytest.raises(LogParseError):
            fn(line)


def test_parse_timezone_normalization_to_utc() -> None:
    ssh_offset = (
        "2026-03-14T13:45:00+05:30 web-01 sshd[42]: Accepted publickey for alice "
        "from 10.0.0.5 port 40000 ssh2: ED25519 SHA256:test"
    )
    assert parse_ssh_line(ssh_offset).timestamp == "2026-03-14T08:15:00"

    access_pos = '192.0.2.1 - - [14/Mar/2026:15:30:00 +0530] "GET / HTTP/1.1" 200 10 "-" "curl"'
    assert parse_nginx_access_line(access_pos).timestamp == "2026-03-14T10:00:00"

    access_neg = '192.0.2.1 - - [14/Mar/2026:03:00:00 -0700] "GET / HTTP/1.1" 200 10 "-" "curl"'
    assert parse_nginx_access_line(access_neg).timestamp == "2026-03-14T10:00:00"


def test_parse_ip_edge_cases() -> None:
    # Invalid IPv4 octet, invalid IPv6, and out-of-range octet.
    for bad_ip in ("256.1.1.1", "192.0.2.999", "2001:db8:::1"):
        with pytest.raises(LogParseError):
            parse_ssh_line(
                f"Mar 14 08:15:23 web-01 sshd[10]: Invalid user x from {bad_ip} port 22"
            )
    # Invalid client IP in Nginx error log falls back to None without crashing.
    err = parse_nginx_error_line(
        "2026/03/14 10:00:00 [error] 1#0: *1 bad client, client: not-an-ip, server: example.test"
    )
    assert err.source_ip is None


