"""Robust log parsers for OpenSSH auth logs and Nginx access/error logs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Literal

LogType = Literal["ssh", "nginx-access", "nginx-error"]


class LogParseError(ValueError):
    """Raised when a log line cannot be parsed or fails field validation."""


@dataclass(frozen=True)
class SshEventRecord:
    """Structured representation of a parsed OpenSSH authentication log entry."""

    timestamp: str
    hostname: str
    process_name: str
    source_ip: str
    username: str
    event_type: str
    failure_reason: str | None
    raw_log: str


@dataclass(frozen=True)
class NginxAccessRecord:
    """Structured representation of a parsed Nginx combined/common access log entry."""

    timestamp: str
    source_ip: str
    method: str
    request_path: str
    status_code: int
    response_size: int
    user_agent: str
    referer: str | None
    raw_log: str


@dataclass(frozen=True)
class NginxErrorRecord:
    """Structured representation of a parsed Nginx error log entry."""

    timestamp: str
    severity: str
    source_ip: str | None
    message: str
    raw_log: str


# OpenSSH syslog header: "Mar 14 08:15:23 web-01 sshd[1234]: <message>"
_SSH_HEADER_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

# OpenSSH ISO-8601 syslog header: "2026-03-14T08:15:23Z web-01 sshd[1234]: <message>"
_SSH_ISO_HEADER_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-]+)(?:\[\d+\])?:\s+(?P<message>.+)$"
)

_SSH_MESSAGE_PATTERNS: list[tuple[str, re.Pattern[str], str | None]] = [
    (
        "failed_password",
        re.compile(
            r"^Failed password for invalid user (?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+\S+)?$"
        ),
        "invalid user and wrong password",
    ),
    (
        "failed_password",
        re.compile(
            r"^Failed password for (?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+\S+)?$"
        ),
        "wrong password",
    ),
    (
        "invalid_user",
        re.compile(
            r"^Invalid user (?P<username>\S+) from (?P<ip>\S+)(?: port \d+)?$"
        ),
        "invalid user",
    ),
    (
        "accepted_publickey",
        re.compile(
            r"^Accepted publickey for (?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+.+)?$"
        ),
        None,
    ),
    (
        "accepted_password",
        re.compile(
            r"^Accepted password for (?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+.+)?$"
        ),
        None,
    ),
]

# Nginx combined/common access log format.
_NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?\s*$'
)

_REQUEST_LINE_RE = re.compile(
    r"^(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\d(?:\.\d)?)?$"
)

# Nginx error log format:
# 2026/03/14 08:15:23 [error] 1234#0: *567 message, client: 192.0.2.10, server: example.com, ...
_NGINX_ERROR_RE = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<severity>[a-zA-Z]+)\]\s+"
    r"(?:\d+#\d+:\s+)?(?:\*\d+\s+)?(?P<message>.+)$"
)

_CLIENT_IP_RE = re.compile(r"\bclient:\s*(?P<ip>[^,\s]+)")

_VALID_SEVERITIES = {"debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"}


def _validate_ip(raw_ip: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError as exc:
        raise LogParseError(f"Invalid IP address: {raw_ip!r}") from exc


def _parse_ssh_timestamp(match: re.Match[str], default_year: int) -> str:
    """Parse classic BSD or ISO-8601 syslog timestamps into ISO-8601 format."""
    if "iso_ts" in match.groupdict() and match.group("iso_ts"):
        raw_ts = match.group("iso_ts")
        normalized = raw_ts[:-1] + "+00:00" if raw_ts.endswith("Z") else raw_ts
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise LogParseError(f"Invalid ISO timestamp: {raw_ts!r}") from exc
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt.strftime("%Y-%m-%dT%H:%M:%S")

    ts_text = f"{default_year} {match.group('month')} {match.group('day')} {match.group('time')}"
    try:
        dt = datetime.strptime(ts_text, "%Y %b %d %H:%M:%S")
    except ValueError as exc:
        raise LogParseError(f"Invalid SSH syslog timestamp: {ts_text!r}") from exc
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def parse_ssh_line(line: str, *, default_year: int = 2026) -> SshEventRecord:
    """Parse a single OpenSSH authentication log line.

    Recognizes:
    - Failed password attempts (including for invalid users)
    - Invalid user attempts
    - Accepted password logins
    - Accepted publickey logins
    """
    raw = line.rstrip("\r\n")
    if not raw.strip():
        raise LogParseError("Empty SSH log line.")

    header = _SSH_HEADER_RE.match(raw) or _SSH_ISO_HEADER_RE.match(raw)
    if header is None:
        raise LogParseError("Line does not match expected OpenSSH syslog format.")

    timestamp = _parse_ssh_timestamp(header, default_year)
    hostname = header.group("hostname")
    process_name = header.group("process")
    message = header.group("message").strip()

    for event_type, pattern, failure_reason in _SSH_MESSAGE_PATTERNS:
        msg_match = pattern.match(message)
        if msg_match is not None:
            source_ip = _validate_ip(msg_match.group("ip"))
            username = msg_match.group("username")
            return SshEventRecord(
                timestamp=timestamp,
                hostname=hostname,
                process_name=process_name,
                source_ip=source_ip,
                username=username,
                event_type=event_type,
                failure_reason=failure_reason,
                raw_log=raw,
            )

    raise LogParseError(f"Unrecognized SSH authentication message: {message!r}")


def parse_nginx_access_line(line: str) -> NginxAccessRecord:
    """Parse a single Nginx access log line in combined or common format."""
    raw = line.rstrip("\r\n")
    if not raw.strip():
        raise LogParseError("Empty Nginx access log line.")

    match = _NGINX_ACCESS_RE.match(raw)
    if match is None:
        raise LogParseError("Line does not match Nginx access log format.")

    source_ip = _validate_ip(match.group("ip"))

    raw_ts = match.group("timestamp")
    try:
        dt = datetime.strptime(raw_ts, "%d/%b/%Y:%H:%M:%S %z")
        timestamp = dt.astimezone(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M:%S")
    except ValueError:
        try:
            dt = datetime.strptime(raw_ts, "%d/%b/%Y:%H:%M:%S")
            timestamp = dt.strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError as exc:
            raise LogParseError(f"Invalid Nginx access timestamp: {raw_ts!r}") from exc

    request_str = match.group("request").strip()
    req_match = _REQUEST_LINE_RE.match(request_str)
    if req_match is not None:
        method = req_match.group("method")
        request_path = req_match.group("path")
    else:
        # Preserve malformed request lines for downstream security detection.
        method = "MALFORMED"
        request_path = request_str or "<empty>"

    status_code = int(match.group("status"))
    if not (100 <= status_code <= 599):
        raise LogParseError(f"HTTP status code out of range: {status_code}")

    size_str = match.group("size")
    response_size = 0 if size_str == "-" else int(size_str)

    raw_referer = match.group("referer")
    referer = None if raw_referer in (None, "", "-") else raw_referer

    raw_ua = match.group("user_agent")
    user_agent = "-" if raw_ua is None else raw_ua

    return NginxAccessRecord(
        timestamp=timestamp,
        source_ip=source_ip,
        method=method,
        request_path=request_path,
        status_code=status_code,
        response_size=response_size,
        user_agent=user_agent,
        referer=referer,
        raw_log=raw,
    )


def parse_nginx_error_line(line: str) -> NginxErrorRecord:
    """Parse a single Nginx error log line."""
    raw = line.rstrip("\r\n")
    if not raw.strip():
        raise LogParseError("Empty Nginx error log line.")

    match = _NGINX_ERROR_RE.match(raw)
    if match is None:
        raise LogParseError("Line does not match Nginx error log format.")

    raw_ts = match.group("timestamp")
    try:
        dt = datetime.strptime(raw_ts, "%Y/%m/%d %H:%M:%S")
    except ValueError as exc:
        raise LogParseError(f"Invalid Nginx error timestamp: {raw_ts!r}") from exc

    severity = match.group("severity").lower()
    if severity not in _VALID_SEVERITIES:
        raise LogParseError(f"Unknown Nginx error severity: {severity!r}")

    message = match.group("message").strip()
    source_ip: str | None = None
    client_match = _CLIENT_IP_RE.search(message)
    if client_match is not None:
        candidate = client_match.group("ip")
        if candidate.startswith("[") and "]:" in candidate:
            candidate = candidate[1:].split("]:", 1)[0]
        elif candidate.count(":") == 1:
            candidate = candidate.split(":", 1)[0]
        try:
            source_ip = _validate_ip(candidate)
        except LogParseError:
            source_ip = None

    return NginxErrorRecord(
        timestamp=dt.strftime("%Y-%m-%dT%H:%M:%S"),
        severity=severity,
        source_ip=source_ip,
        message=message,
        raw_log=raw,
    )


def detect_log_type(lines: Iterable[str]) -> LogType:
    """Heuristically identify the log type from sample lines."""
    scores: dict[LogType, int] = {"ssh": 0, "nginx-access": 0, "nginx-error": 0}
    checked = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        checked += 1
        if _SSH_HEADER_RE.match(stripped) or _SSH_ISO_HEADER_RE.match(stripped):
            scores["ssh"] += 1
        elif _NGINX_ACCESS_RE.match(stripped):
            scores["nginx-access"] += 1
        elif _NGINX_ERROR_RE.match(stripped):
            scores["nginx-error"] += 1
        if checked >= 25:
            break

    best_type, best_score = max(scores.items(), key=lambda item: item[1])
    if best_score == 0:
        raise LogParseError(
            "Unable to automatically detect log type. Specify --type ssh|nginx-access|nginx-error."
        )
    return best_type
