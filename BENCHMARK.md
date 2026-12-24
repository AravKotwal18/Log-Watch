# LogWatch Performance Benchmark Results

All numbers below were measured by running [`scripts/benchmark.py`](scripts/benchmark.py) against the **production `logwatch.ingestion.ingest_file()` pipeline** on reproducible synthetic datasets (`seed=42`).

## Environment

- **Python:** 3.15.3
- **Platform:** Windows-11-10.0.26300-SP0
- **Pipeline:** `logwatch.ingestion.ingest_file()` with `batch_size=2000`
- **Memory measurement:** Python `tracemalloc` peak traced memory (covers Python allocations; does not include SQLite's internal C-heap page cache)

## Ingestion Results

| Dataset Size | Parsed OK | Rejected | File Hash Time | Parse Time | DB Insert Time | Total Time | Throughput | Peak Python Memory |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 9,975 | 25 | 0.090 s | 3.048 s | 0.276 s | 3.752 s | 2,665 rec/s | 2.40 MiB |
| 50,000 | 49,879 | 121 | 0.134 s | 13.180 s | 1.805 s | 16.376 s | 3,053 rec/s | 1.71 MiB |
| 100,000 | 99,760 | 240 | 0.148 s | 25.676 s | 2.419 s | 30.507 s | 3,278 rec/s | 1.59 MiB |

### Observations

- Streaming SHA-256 file hashing adds minimal overhead (**0.148 s** for 100,000 records, ~0.5% of total time).
- Parsing dominates total runtime (~80–84%), driven primarily by `datetime.strptime()` and regex matching in Python.
- Batched SQLite transactions with WAL mode insert 100,000 records in **2.419 s**.
- Streaming line-by-line reads keep peak Python memory nearly flat (~1.6–2.4 MiB) across a 10× dataset increase.
- `tracemalloc` adds overhead while active; uninstrumented CLI ingestion runs faster than benchmark timings.

## SQLite Index Verification (`EXPLAIN QUERY PLAN`)

Verified on the 100,000-record database generated during the benchmark run:

```text
ssh_by_ip:            SEARCH ssh_events USING INDEX idx_ssh_events_source_ip (source_ip=?)
ssh_by_event_type:    SEARCH ssh_events USING INDEX idx_ssh_events_event_type (event_type=?)
nginx_by_status:      SEARCH nginx_access USING INDEX idx_nginx_access_status_code (status_code=?)
ingestion_run_lookup: SEARCH ingestion_runs USING INDEX idx_ingestion_runs_file_hash (file_hash=? AND log_type=?)
```

## Reproducing

```powershell
python scripts/benchmark.py
```
