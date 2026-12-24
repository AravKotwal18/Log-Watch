"""SQLite database management for LogWatch."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

from logwatch.parser import NginxAccessRecord, NginxErrorRecord, SshEventRecord

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ingestion_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    log_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed')),
    last_line_number INTEGER NOT NULL DEFAULT 0,
    lines_read INTEGER NOT NULL DEFAULT 0,
    inserted_count INTEGER NOT NULL DEFAULT 0,
    parse_error_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS ssh_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ingestion_run_id INTEGER,
    line_number INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    hostname TEXT NOT NULL,
    process_name TEXT NOT NULL DEFAULT 'sshd',
    source_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    failure_reason TEXT,
    raw_log TEXT NOT NULL,
    FOREIGN KEY (ingestion_run_id) REFERENCES ingestion_runs(id) ON DELETE CASCADE,
    UNIQUE (ingestion_run_id, line_number)
);

CREATE TABLE IF NOT EXISTS nginx_access (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ingestion_run_id INTEGER,
    line_number INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    method TEXT NOT NULL,
    request_path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_size INTEGER NOT NULL,
    user_agent TEXT NOT NULL,
    referer TEXT,
    raw_log TEXT NOT NULL,
    FOREIGN KEY (ingestion_run_id) REFERENCES ingestion_runs(id) ON DELETE CASCADE,
    UNIQUE (ingestion_run_id, line_number)
);

CREATE TABLE IF NOT EXISTS nginx_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ingestion_run_id INTEGER,
    line_number INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    message TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    FOREIGN KEY (ingestion_run_id) REFERENCES ingestion_runs(id) ON DELETE CASCADE,
    UNIQUE (ingestion_run_id, line_number)
);

CREATE TABLE IF NOT EXISTS parse_errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ingestion_run_id INTEGER,
    filename TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    raw_log TEXT NOT NULL,
    error_message TEXT NOT NULL,
    FOREIGN KEY (ingestion_run_id) REFERENCES ingestion_runs(id) ON DELETE CASCADE,
    UNIQUE (ingestion_run_id, line_number)
);

CREATE INDEX IF NOT EXISTS idx_ingestion_runs_file_hash ON ingestion_runs(file_hash, log_type);
CREATE INDEX IF NOT EXISTS idx_ingestion_runs_status ON ingestion_runs(status);

CREATE INDEX IF NOT EXISTS idx_ssh_events_source_ip ON ssh_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_ssh_events_timestamp ON ssh_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_ssh_events_event_type ON ssh_events(event_type);

CREATE INDEX IF NOT EXISTS idx_nginx_access_source_ip ON nginx_access(source_ip);
CREATE INDEX IF NOT EXISTS idx_nginx_access_timestamp ON nginx_access(timestamp);
CREATE INDEX IF NOT EXISTS idx_nginx_access_status_code ON nginx_access(status_code);

CREATE INDEX IF NOT EXISTS idx_nginx_errors_source_ip ON nginx_errors(source_ip);
CREATE INDEX IF NOT EXISTS idx_nginx_errors_timestamp ON nginx_errors(timestamp);
CREATE INDEX IF NOT EXISTS idx_nginx_errors_severity ON nginx_errors(severity);

CREATE INDEX IF NOT EXISTS idx_parse_errors_filename ON parse_errors(filename);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_file_hash(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute a streaming SHA-256 hash for a log file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


class Database:
    """Manages SQLite persistence, ingestion tracking, and parameterized queries."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")

    def __enter__(self) -> Database:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not already exist."""
        with self._conn:
            self._conn.executescript(SCHEMA_SQL)

    def find_ingestion_run(self, file_hash: str, log_type: str) -> dict[str, object] | None:
        """Return the most recent ingestion run for a given file hash and log type."""
        row = self._conn.execute(
            """
            SELECT *
            FROM ingestion_runs
            WHERE file_hash = ? AND log_type = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (file_hash, log_type),
        ).fetchone()
        return dict(row) if row is not None else None

    def create_ingestion_run(
        self,
        *,
        file_path: str,
        file_name: str,
        file_hash: str,
        file_size: int,
        log_type: str,
    ) -> int:
        """Create a new in_progress ingestion run and return its ID."""
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO ingestion_runs (
                    file_path, file_name, file_hash, file_size, log_type, status, started_at
                ) VALUES (?, ?, ?, ?, ?, 'in_progress', ?)
                """,
                (file_path, file_name, file_hash, file_size, log_type, _utc_now_iso()),
            )
            return int(cursor.lastrowid)

    def mark_ingestion_run_resumed(self, run_id: int) -> None:
        """Mark a previously failed/interrupted run as in_progress again."""
        with self._conn:
            self._conn.execute(
                """
                UPDATE ingestion_runs
                SET status = 'in_progress', error_message = NULL
                WHERE id = ?
                """,
                (run_id,),
            )

    def complete_ingestion_run(self, run_id: int) -> None:
        """Mark an ingestion run as completed."""
        with self._conn:
            self._conn.execute(
                """
                UPDATE ingestion_runs
                SET status = 'completed', completed_at = ?, error_message = NULL
                WHERE id = ?
                """,
                (_utc_now_iso(), run_id),
            )

    def fail_ingestion_run(self, run_id: int, error_message: str) -> None:
        """Mark an ingestion run as failed while preserving committed progress."""
        with self._conn:
            self._conn.execute(
                """
                UPDATE ingestion_runs
                SET status = 'failed', error_message = ?
                WHERE id = ?
                """,
                (error_message, run_id),
            )

    def fetch_ingestion_runs(self) -> list[dict[str, object]]:
        """Return all recorded ingestion runs ordered newest first."""
        cursor = self._conn.execute(
            "SELECT * FROM ingestion_runs ORDER BY id DESC"
        )
        return [dict(row) for row in cursor.fetchall()]

    def commit_ingestion_batch(
        self,
        *,
        run_id: int,
        log_type: str,
        records: Sequence[tuple[int, object]],
        parse_errors: Sequence[tuple[str, int, str, str]],
        last_line_number: int,
        lines_read_delta: int,
        skipped_delta: int,
    ) -> tuple[int, int]:
        """Atomically insert a parsed batch, parse errors, and update run progress.

        Returns (inserted_records, inserted_parse_errors).
        """
        inserted_records = 0
        inserted_errors = 0

        with self._conn:
            if records:
                before = self._conn.total_changes
                if log_type == "ssh":
                    rows = [
                        (
                            run_id,
                            line_no,
                            rec.timestamp,
                            rec.hostname,
                            rec.process_name,
                            rec.source_ip,
                            rec.username,
                            rec.event_type,
                            rec.failure_reason,
                            rec.raw_log,
                        )
                        for line_no, rec in records  # type: ignore[union-attr]
                    ]
                    self._conn.executemany(
                        """
                        INSERT OR IGNORE INTO ssh_events (
                            ingestion_run_id, line_number, timestamp, hostname, process_name,
                            source_ip, username, event_type, failure_reason, raw_log
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
                elif log_type == "nginx-access":
                    rows = [
                        (
                            run_id,
                            line_no,
                            rec.timestamp,
                            rec.source_ip,
                            rec.method,
                            rec.request_path,
                            rec.status_code,
                            rec.response_size,
                            rec.user_agent,
                            rec.referer,
                            rec.raw_log,
                        )
                        for line_no, rec in records  # type: ignore[union-attr]
                    ]
                    self._conn.executemany(
                        """
                        INSERT OR IGNORE INTO nginx_access (
                            ingestion_run_id, line_number, timestamp, source_ip, method,
                            request_path, status_code, response_size, user_agent, referer, raw_log
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
                elif log_type == "nginx-error":
                    rows = [
                        (
                            run_id,
                            line_no,
                            rec.timestamp,
                            rec.severity,
                            rec.source_ip,
                            rec.message,
                            rec.raw_log,
                        )
                        for line_no, rec in records  # type: ignore[union-attr]
                    ]
                    self._conn.executemany(
                        """
                        INSERT OR IGNORE INTO nginx_errors (
                            ingestion_run_id, line_number, timestamp, severity,
                            source_ip, message, raw_log
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
                else:
                    raise ValueError(f"Unsupported log type: {log_type!r}")
                inserted_records = self._conn.total_changes - before

            if parse_errors:
                before = self._conn.total_changes
                rows = [
                    (run_id, filename, line_no, raw_log, error_message)
                    for filename, line_no, raw_log, error_message in parse_errors
                ]
                self._conn.executemany(
                    """
                    INSERT OR IGNORE INTO parse_errors (
                        ingestion_run_id, filename, line_number, raw_log, error_message
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                inserted_errors = self._conn.total_changes - before

            self._conn.execute(
                """
                UPDATE ingestion_runs
                SET last_line_number = ?,
                    lines_read = lines_read + ?,
                    inserted_count = inserted_count + ?,
                    parse_error_count = parse_error_count + ?,
                    skipped_count = skipped_count + ?
                WHERE id = ?
                """,
                (
                    last_line_number,
                    lines_read_delta,
                    inserted_records,
                    inserted_errors,
                    skipped_delta,
                    run_id,
                ),
            )

        return inserted_records, inserted_errors

    def insert_ssh_events(self, records: Sequence[SshEventRecord]) -> int:
        """Insert SSH records directly in a transaction, returning inserted count."""
        if not records:
            return 0
        before = self._conn.total_changes
        rows = [
            (
                None,
                idx,
                rec.timestamp,
                rec.hostname,
                rec.process_name,
                rec.source_ip,
                rec.username,
                rec.event_type,
                rec.failure_reason,
                rec.raw_log,
            )
            for idx, rec in enumerate(records, start=1)
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO ssh_events (
                    ingestion_run_id, line_number, timestamp, hostname, process_name,
                    source_ip, username, event_type, failure_reason, raw_log
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return self._conn.total_changes - before

    def insert_nginx_access(self, records: Sequence[NginxAccessRecord]) -> int:
        """Insert Nginx access records directly in a transaction, returning inserted count."""
        if not records:
            return 0
        before = self._conn.total_changes
        rows = [
            (
                None,
                idx,
                rec.timestamp,
                rec.source_ip,
                rec.method,
                rec.request_path,
                rec.status_code,
                rec.response_size,
                rec.user_agent,
                rec.referer,
                rec.raw_log,
            )
            for idx, rec in enumerate(records, start=1)
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO nginx_access (
                    ingestion_run_id, line_number, timestamp, source_ip, method,
                    request_path, status_code, response_size, user_agent, referer, raw_log
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return self._conn.total_changes - before

    def insert_nginx_errors(self, records: Sequence[NginxErrorRecord]) -> int:
        """Insert Nginx error records directly in a transaction, returning inserted count."""
        if not records:
            return 0
        before = self._conn.total_changes
        rows = [
            (
                None,
                idx,
                rec.timestamp,
                rec.severity,
                rec.source_ip,
                rec.message,
                rec.raw_log,
            )
            for idx, rec in enumerate(records, start=1)
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO nginx_errors (
                    ingestion_run_id, line_number, timestamp, severity,
                    source_ip, message, raw_log
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return self._conn.total_changes - before

    def insert_parse_errors(self, errors: Sequence[tuple[str, int, str, str]]) -> int:
        """Insert parsing errors directly as (filename, line_number, raw_log, error_message)."""
        if not errors:
            return 0
        before = self._conn.total_changes
        rows = [
            (None, filename, line_number, raw_log, error_message)
            for filename, line_number, raw_log, error_message in errors
        ]
        with self._conn:
            self._conn.executemany(
                """
                INSERT INTO parse_errors (
                    ingestion_run_id, filename, line_number, raw_log, error_message
                ) VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
        return self._conn.total_changes - before

    def list_indexes(self) -> list[str]:
        """Return names of all user-defined indexes."""
        cursor = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%' ORDER BY name"
        )
        return [row["name"] for row in cursor.fetchall()]

    def explain_query_plan(self, sql: str, params: Sequence[object] = ()) -> list[str]:
        """Return SQLite EXPLAIN QUERY PLAN detail lines for a query."""
        cursor = self._conn.execute(f"EXPLAIN QUERY PLAN {sql}", params)
        return [str(row["detail"]) for row in cursor.fetchall()]

    def fetch_table_counts(self) -> dict[str, int]:
        """Return row counts for all LogWatch tables."""
        tables = ("ssh_events", "nginx_access", "nginx_errors", "parse_errors", "ingestion_runs")
        counts: dict[str, int] = {}
        for table in tables:
            row = self._conn.execute(f"SELECT COUNT(*) AS count FROM {table}").fetchone()
            counts[table] = int(row["count"])
        return counts

    def fetch_ssh_summary(self) -> dict[str, int]:
        """Return total, failed, invalid-user, and successful SSH event counts."""
        row = self._conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN event_type IN ('failed_password', 'invalid_user') THEN 1 ELSE 0 END) AS failed,
                SUM(CASE WHEN event_type = 'invalid_user' THEN 1 ELSE 0 END) AS invalid_user,
                SUM(CASE WHEN event_type IN ('accepted_password', 'accepted_publickey') THEN 1 ELSE 0 END) AS successful
            FROM ssh_events
            """
        ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "failed": int(row["failed"] or 0),
            "invalid_user": int(row["invalid_user"] or 0),
            "successful": int(row["successful"] or 0),
        }

    def fetch_top_ssh_ips(self, limit: int = 10) -> list[dict[str, object]]:
        """Return the most active source IPs in ssh_events."""
        cursor = self._conn.execute(
            """
            SELECT source_ip, COUNT(*) AS event_count
            FROM ssh_events
            GROUP BY source_ip
            ORDER BY event_count DESC, source_ip ASC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def fetch_top_http_ips(self, limit: int = 10) -> list[dict[str, object]]:
        """Return the most active source IPs in nginx_access."""
        cursor = self._conn.execute(
            """
            SELECT source_ip, COUNT(*) AS request_count
            FROM nginx_access
            GROUP BY source_ip
            ORDER BY request_count DESC, source_ip ASC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def fetch_http_status_distribution(self) -> list[dict[str, int]]:
        """Return counts grouped by HTTP status code."""
        cursor = self._conn.execute(
            """
            SELECT status_code, COUNT(*) AS count
            FROM nginx_access
            GROUP BY status_code
            ORDER BY status_code ASC
            """
        )
        return [
            {"status_code": int(row["status_code"]), "count": int(row["count"])}
            for row in cursor.fetchall()
        ]

    def fetch_failed_ssh_events(self) -> list[dict[str, str]]:
        """Return failed SSH events ordered by source IP and timestamp."""
        cursor = self._conn.execute(
            """
            SELECT source_ip, timestamp, username, event_type, failure_reason, hostname, raw_log
            FROM ssh_events
            WHERE event_type IN ('failed_password', 'invalid_user')
            ORDER BY source_ip ASC, timestamp ASC
            """
        )
        return [dict(row) for row in cursor.fetchall()]

    def fetch_http_error_rates(self, min_requests: int = 1) -> list[dict[str, object]]:
        """Return per-IP HTTP request totals and 4xx/5xx counts."""
        cursor = self._conn.execute(
            """
            SELECT
                source_ip,
                COUNT(*) AS total_requests,
                SUM(CASE WHEN status_code BETWEEN 400 AND 499 THEN 1 ELSE 0 END) AS status_4xx,
                SUM(CASE WHEN status_code BETWEEN 500 AND 599 THEN 1 ELSE 0 END) AS status_5xx
            FROM nginx_access
            GROUP BY source_ip
            HAVING COUNT(*) >= ?
            ORDER BY (status_4xx + status_5xx) * 1.0 / COUNT(*) DESC, total_requests DESC
            """,
            (min_requests,),
        )
        return [dict(row) for row in cursor.fetchall()]

    def fetch_nginx_access_rows(self) -> Iterable[dict[str, object]]:
        """Yield nginx_access rows for streaming pattern detection."""
        cursor = self._conn.execute(
            """
            SELECT id, timestamp, source_ip, method, request_path, status_code
            FROM nginx_access
            ORDER BY id ASC
            """
        )
        for row in cursor:
            yield dict(row)

    def fetch_parse_error_summary(self, limit: int = 20) -> dict[str, object]:
        """Return total parse errors and counts grouped by filename and sample entries."""
        total_row = self._conn.execute("SELECT COUNT(*) AS total FROM parse_errors").fetchone()
        by_file_cursor = self._conn.execute(
            """
            SELECT filename, COUNT(*) AS count
            FROM parse_errors
            GROUP BY filename
            ORDER BY count DESC, filename ASC
            """
        )
        sample_cursor = self._conn.execute(
            """
            SELECT filename, line_number, error_message, raw_log
            FROM parse_errors
            ORDER BY id ASC
            LIMIT ?
            """,
            (limit,),
        )
        return {
            "total": int(total_row["total"] or 0),
            "by_file": [dict(row) for row in by_file_cursor.fetchall()],
            "samples": [dict(row) for row in sample_cursor.fetchall()],
        }
