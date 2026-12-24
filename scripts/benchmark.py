"""Reproducible performance benchmark for LogWatch (10K, 50K, 100K entries)."""

from __future__ import annotations

import platform
import tempfile
import time
import tracemalloc
from pathlib import Path

from logwatch.database import Database
from logwatch.parser import (
    LogParseError,
    parse_nginx_access_line,
    parse_nginx_error_line,
    parse_ssh_line,
)
from logwatch.sample_data import generate_sample_logs

SCALES: list[tuple[str, int, int, int]] = [
    ("10,000", 2500, 7000, 500),
    ("50,000", 12000, 35500, 2500),
    ("100,000", 24000, 71000, 5000),
]


def _benchmark_scale(
    label: str, ssh_count: int, access_count: int, error_count: int, *, seed: int = 42
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="logwatch_bench_") as tmpdir:
        tmp = Path(tmpdir)
        paths = generate_sample_logs(
            tmp / "sample",
            ssh_count=ssh_count,
            access_count=access_count,
            error_count=error_count,
            seed=seed,
        )
        db_path = tmp / "bench.db"

        tracemalloc.start()
        t_total_start = time.perf_counter()
        parse_seconds = 0.0
        insert_seconds = 0.0
        parsed_ok = 0
        rejected = 0

        with Database(db_path) as db:
            db.init_schema()

            for log_type, file_path, parser_fn in (
                ("ssh", paths["auth"], lambda line: parse_ssh_line(line, default_year=2026)),
                ("nginx-access", paths["access"], parse_nginx_access_line),
                ("nginx-error", paths["error"], parse_nginx_error_line),
            ):
                run_id = db.create_ingestion_run(
                    file_path=str(file_path),
                    file_name=file_path.name,
                    file_hash=f"bench-{label}-{log_type}",
                    file_size=file_path.stat().st_size,
                    log_type=log_type,
                )
                batch: list[tuple[int, object]] = []
                errors: list[tuple[str, int, str, str]] = []
                read_delta = 0
                skip_delta = 0
                last_line = 0

                def flush() -> None:
                    nonlocal insert_seconds, read_delta, skip_delta
                    if not (batch or errors or read_delta or skip_delta):
                        return
                    t_ins = time.perf_counter()
                    db.commit_ingestion_batch(
                        run_id=run_id,
                        log_type=log_type,
                        records=batch,
                        parse_errors=errors,
                        last_line_number=last_line,
                        lines_read_delta=read_delta,
                        skipped_delta=skip_delta,
                    )
                    insert_seconds += time.perf_counter() - t_ins
                    batch.clear()
                    errors.clear()
                    read_delta = 0
                    skip_delta = 0

                with file_path.open("r", encoding="utf-8", errors="replace") as handle:
                    for line_no, line in enumerate(handle, start=1):
                        last_line = line_no
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            skip_delta += 1
                            continue
                        read_delta += 1
                        t_p = time.perf_counter()
                        try:
                            rec = parser_fn(line)
                            batch.append((line_no, rec))
                            parsed_ok += 1
                        except LogParseError as exc:
                            errors.append((file_path.name, line_no, line.rstrip("\r\n"), str(exc)))
                            rejected += 1
                        parse_seconds += time.perf_counter() - t_p
                        if len(batch) + len(errors) >= 2000:
                            flush()

                flush()
                db.complete_ingestion_run(run_id)

            plans = {
                "ssh_by_ip": db.explain_query_plan(
                    "SELECT * FROM ssh_events WHERE source_ip = ?", ("198.51.100.200",)
                ),
                "ssh_by_event_type": db.explain_query_plan(
                    "SELECT * FROM ssh_events WHERE event_type = ?", ("failed_password",)
                ),
                "nginx_by_status": db.explain_query_plan(
                    "SELECT * FROM nginx_access WHERE status_code = ?", (404,)
                ),
                "ingestion_run_lookup": db.explain_query_plan(
                    "SELECT * FROM ingestion_runs WHERE file_hash = ? AND log_type = ?",
                    ("bench", "ssh"),
                ),
            }

        total_seconds = time.perf_counter() - t_total_start
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        return {
            "label": label,
            "total_records": ssh_count + access_count + error_count,
            "parsed_ok": parsed_ok,
            "rejected": rejected,
            "parse_seconds": parse_seconds,
            "insert_seconds": insert_seconds,
            "total_seconds": total_seconds,
            "peak_mb": peak_bytes / (1024 * 1024),
            "throughput": (parsed_ok + rejected) / total_seconds if total_seconds > 0 else 0.0,
            "plans": plans,
        }


def main() -> None:
    print(f"Python: {platform.python_version()} | Platform: {platform.platform()}")
    print()
    results = []
    for label, s_cnt, a_cnt, e_cnt in SCALES:
        res = _benchmark_scale(label, s_cnt, a_cnt, e_cnt)
        results.append(res)
        print(
            f"[{res['label']}] parsed={res['parsed_ok']} rejected={res['rejected']} "
            f"parse={res['parse_seconds']:.3f}s insert={res['insert_seconds']:.3f}s "
            f"total={res['total_seconds']:.3f}s throughput={res['throughput']:.0f} rec/s "
            f"peak_mem={res['peak_mb']:.2f} MiB"
        )
    print("\nEXPLAIN QUERY PLAN (from 100,000-record database):")
    for name, details in results[-1]["plans"].items():
        print(f"  {name}: {' | '.join(details)}")


if __name__ == "__main__":
    main()
