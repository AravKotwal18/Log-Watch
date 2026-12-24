# LogWatch Performance Benchmark Results

All numbers below were measured by running [`scripts/benchmark.py`](scripts/benchmark.py) on synthetic reproducible datasets (`seed=42`).

## Environment

- **Python:** 3.15.3
- **Platform:** Windows-11-10.0.26300-SP0
- **Batch size:** 2,000 records per SQLite transaction
- **Memory measurement:** Python `tracemalloc` peak traced memory (covers Python allocations; does not include SQLite's internal C-heap page cache)

## Ingestion Results

| Dataset Size | Parsed OK | Rejected (Parse Errors) | Parse Time | DB Insert Time | Total Time | Throughput | Peak Python Memory |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 9,975 | 25 | 3.460 s | 0.411 s | 4.290 s | 2,331 rec/s | 2.39 MiB |
| 50,000 | 49,879 | 121 | 15.122 s | 1.822 s | 18.073 s | 2,766 rec/s | 1.70 MiB |
| 100,000 | 99,760 | 240 | 26.260 s | 3.463 s | 31.551 s | 3,169 rec/s | 1.58 MiB |

### Observations

- Parsing accounts for the majority of total ingestion time (~80–83%), largely due to `datetime.strptime()` and regex matching inside the Python loop.
- Batched SQLite transactions with WAL mode insert 100,000 records in **3.463 s**.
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
