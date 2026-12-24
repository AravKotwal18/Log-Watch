"""Streaming log ingestion pipeline with source-file tracking and safe resume."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence

from logwatch.database import Database, compute_file_hash
from logwatch.parser import (
    LogParseError,
    LogType,
    detect_log_type,
    parse_nginx_access_line,
    parse_nginx_error_line,
    parse_ssh_line,
)

logger = logging.getLogger(__name__)


@dataclass
class IngestionSummary:
    """Statistics produced when ingesting a single log file."""

    file_path: str
    log_type: LogType
    run_id: int | None = None
    lines_read: int = 0
    inserted: int = 0
    parse_errors: int = 0
    skipped_blank: int = 0
    already_ingested: bool = False
    resumed_from_line: int = 0


def ingest_file(
    db: Database,
    file_path: Path | str,
    log_type: LogType | Literal["auto"] = "auto",
    *,
    default_year: int = 2026,
    batch_size: int = 2000,
    force: bool = False,
) -> IngestionSummary:
    """Stream a log file line by line, parse entries, and store them in SQLite.

    Source-file tracking behavior:
    - Computes the file's SHA-256 content hash.
    - If an identical file (same hash and log_type) already completed ingestion
      and ``force`` is False, skips re-import and returns ``already_ingested=True``.
    - If a previous run for the same file is ``in_progress`` or ``failed``,
      resumes from ``last_line_number + 1`` without duplicating already-committed rows.
    - Legitimate repeated identical log lines within the same file (or across
      different files) are preserved.
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1.")

    resolved_type: LogType
    if log_type == "auto":
        with path.open("r", encoding="utf-8", errors="replace") as preview:
            resolved_type = detect_log_type(preview)
    else:
        resolved_type = log_type

    resolved_path = str(path.resolve())
    file_size = path.stat().st_size
    file_hash = compute_file_hash(path)

    existing = db.find_ingestion_run(file_hash, resolved_type)
    resume_after_line = 0
    if existing is not None and not force:
        if existing["status"] == "completed":
            logger.info(
                "Skipping %s (%s): identical file already ingested in run #%d.",
                path,
                resolved_type,
                existing["id"],
            )
            return IngestionSummary(
                file_path=str(path),
                log_type=resolved_type,
                run_id=int(existing["id"]),
                already_ingested=True,
            )
        run_id = int(existing["id"])
        resume_after_line = int(existing["last_line_number"])
        db.mark_ingestion_run_resumed(run_id)
        logger.info(
            "Resuming %s (%s) run #%d from after line %d.",
            path,
            resolved_type,
            run_id,
            resume_after_line,
        )
    else:
        run_id = db.create_ingestion_run(
            file_path=resolved_path,
            file_name=path.name,
            file_hash=file_hash,
            file_size=file_size,
            log_type=resolved_type,
        )

    summary = IngestionSummary(
        file_path=str(path),
        log_type=resolved_type,
        run_id=run_id,
        resumed_from_line=resume_after_line,
    )
    record_batch: list[tuple[int, object]] = []
    parse_error_batch: list[tuple[str, int, str, str]] = []
    lines_read_delta = 0
    skipped_delta = 0
    last_line_seen = resume_after_line

    def flush() -> None:
        nonlocal lines_read_delta, skipped_delta
        if not (record_batch or parse_error_batch or lines_read_delta or skipped_delta):
            return
        ins, errs = db.commit_ingestion_batch(
            run_id=run_id,
            log_type=resolved_type,
            records=record_batch,
            parse_errors=parse_error_batch,
            last_line_number=last_line_seen,
            lines_read_delta=lines_read_delta,
            skipped_delta=skipped_delta,
        )
        summary.inserted += ins
        summary.parse_errors += errs
        record_batch.clear()
        parse_error_batch.clear()
        lines_read_delta = 0
        skipped_delta = 0

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, line in enumerate(handle, start=1):
                if line_number <= resume_after_line:
                    continue
                last_line_seen = line_number

                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    summary.skipped_blank += 1
                    skipped_delta += 1
                    continue

                summary.lines_read += 1
                lines_read_delta += 1
                try:
                    if resolved_type == "ssh":
                        record_batch.append((line_number, parse_ssh_line(line, default_year=default_year)))
                    elif resolved_type == "nginx-access":
                        record_batch.append((line_number, parse_nginx_access_line(line)))
                    elif resolved_type == "nginx-error":
                        record_batch.append((line_number, parse_nginx_error_line(line)))
                    else:
                        raise ValueError(f"Unsupported log type: {resolved_type!r}")
                except LogParseError as exc:
                    parse_error_batch.append(
                        (path.name, line_number, line.rstrip("\r\n"), str(exc))
                    )

                if len(record_batch) + len(parse_error_batch) >= batch_size:
                    flush()

        flush()
        db.complete_ingestion_run(run_id)
    except Exception as exc:
        # Flush any progress made before the error? No: keep only fully committed batches
        # so resume starts deterministically right after the last committed batch.
        db.fail_ingestion_run(run_id, str(exc))
        raise

    logger.info(
        "Ingested %s (%s, run #%d): read=%d inserted=%d parse_errors=%d skipped=%d resumed_from=%d",
        summary.file_path,
        summary.log_type,
        run_id,
        summary.lines_read,
        summary.inserted,
        summary.parse_errors,
        summary.skipped_blank,
        summary.resumed_from_line,
    )
    return summary


def ingest_files(
    db: Database,
    file_paths: Sequence[Path | str],
    log_type: LogType | Literal["auto"] = "auto",
    *,
    default_year: int = 2026,
    batch_size: int = 2000,
    force: bool = False,
) -> list[IngestionSummary]:
    """Ingest one or more log files sequentially."""
    return [
        ingest_file(
            db,
            path,
            log_type=log_type,
            default_year=default_year,
            batch_size=batch_size,
            force=force,
        )
        for path in file_paths
    ]
