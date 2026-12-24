"""Reproducible performance benchmark for the production ingest_file() pipeline.

Measures file hashing, parsing, SQLite batch insertion, and total end-to-end
time across 10,000, 50,000, and 100,000 synthetic log entries by wrapping the
real functions called inside ``logwatch.ingestion.ingest_file()``.
"""

from __future__ import annotations

import platform
import tempfile
import time
import tracemalloc
from pathlib import Path

import logwatch.ingestion as ingestion_mod
from logwatch.database import Database
from logwatch.ingestion import ingest_file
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

        timings = {"hash": 0.0, "parse": 0.0, "insert": 0.0}
        parsed_ok = 0
        rejected = 0

        # Wrap the actual functions called by ingest_file() so we benchmark
        # the real production pipeline without duplicating its logic.
        orig_hash = ingestion_mod.compute_file_hash
        orig_ssh = ingestion_mod.parse_ssh_line
        orig_access = ingestion_mod.parse_nginx_access_line
        orig_error = ingestion_mod.parse_nginx_error_line

        def timed_hash(file_path: Path, *args, **kwargs) -> str:
            t0 = time.perf_counter()
            try:
                return orig_hash(file_path, *args, **kwargs)
            finally:
                timings["hash"] += time.perf_counter() - t0

        def _wrap_parser(fn):
            def wrapper(*args, **kwargs):
                t0 = time.perf_counter()
                try:
                    return fn(*args, **kwargs)
                finally:
                    timings["parse"] += time.perf_counter() - t0

            return wrapper

        ingestion_mod.compute_file_hash = timed_hash
        ingestion_mod.parse_ssh_line = _wrap_parser(orig_ssh)
        ingestion_mod.parse_nginx_access_line = _wrap_parser(orig_access)
        ingestion_mod.parse_nginx_error_line = _wrap_parser(orig_error)

        try:
            tracemalloc.start()
            t_total_start = time.perf_counter()

            with Database(db_path) as db:
                db.init_schema()
                orig_commit = db.commit_ingestion_batch

                def timed_commit(**kwargs):
                    t0 = time.perf_counter()
                    try:
                        return orig_commit(**kwargs)
                    finally:
                        timings["insert"] += time.perf_counter() - t0

                db.commit_ingestion_batch = timed_commit  # type: ignore[method-assign]

                for log_type, file_path in (
                    ("ssh", paths["auth"]),
                    ("nginx-access", paths["access"]),
                    ("nginx-error", paths["error"]),
                ):
                    summary = ingest_file(
                        db, file_path, log_type=log_type, default_year=2026, batch_size=2000
                    )
                    parsed_ok += summary.inserted
                    rejected += summary.parse_errors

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
        finally:
            ingestion_mod.compute_file_hash = orig_hash
            ingestion_mod.parse_ssh_line = orig_ssh
            ingestion_mod.parse_nginx_access_line = orig_access
            ingestion_mod.parse_nginx_error_line = orig_error

        total_records = parsed_ok + rejected
        return {
            "label": label,
            "total_records": total_records,
            "parsed_ok": parsed_ok,
            "rejected": rejected,
            "hash_seconds": timings["hash"],
            "parse_seconds": timings["parse"],
            "insert_seconds": timings["insert"],
            "total_seconds": total_seconds,
            "peak_mb": peak_bytes / (1024 * 1024),
            "throughput": total_records / total_seconds if total_seconds > 0 else 0.0,
            "plans": plans,
        }


def main() -> None:
    print(f"Python: {platform.python_version()} | Platform: {platform.platform()}")
    print("Pipeline: production logwatch.ingestion.ingest_file() (batch_size=2000)")
    print()
    results = []
    for label, s_cnt, a_cnt, e_cnt in SCALES:
        res = _benchmark_scale(label, s_cnt, a_cnt, e_cnt)
        results.append(res)
        print(
            f"[{res['label']}] parsed={res['parsed_ok']} rejected={res['rejected']} "
            f"hash={res['hash_seconds']:.3f}s parse={res['parse_seconds']:.3f}s "
            f"insert={res['insert_seconds']:.3f}s total={res['total_seconds']:.3f}s "
            f"throughput={res['throughput']:.0f} rec/s peak_mem={res['peak_mb']:.2f} MiB"
        )
    print("\nEXPLAIN QUERY PLAN (from 100,000-record database):")
    for name, details in results[-1]["plans"].items():
        print(f"  {name}: {' | '.join(details)}")


if __name__ == "__main__":
    main()
