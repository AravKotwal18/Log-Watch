"""Integration tests for source-file tracked ingestion and safe resume."""

from __future__ import annotations

from pathlib import Path

import pytest

from logwatch.database import Database
from logwatch.ingestion import ingest_file


def test_ingest_same_file_twice_skips_second_import(db: Database, tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "\n".join(
            [
                "# SYNTHETIC TEST DATA",
                "",
                "Mar 14 08:15:23 web-01 sshd[10]: Failed password for root from 198.51.100.1 port 1234 ssh2",
                "CORRUPTED LINE",
                "Mar 14 08:15:30 web-01 sshd[11]: Accepted publickey for alice from 10.0.0.1 port 2345 ssh2: ED25519 SHA256:abc",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    first = ingest_file(db, log_file, log_type="ssh", default_year=2026)
    assert first.inserted == 2
    assert first.parse_errors == 1
    assert first.skipped_blank == 2
    assert first.already_ingested is False

    second = ingest_file(db, log_file, log_type="ssh", default_year=2026)
    assert second.already_ingested is True
    assert second.inserted == 0
    assert second.run_id == first.run_id

    counts = db.fetch_table_counts()
    assert counts["ssh_events"] == 2
    assert counts["parse_errors"] == 1
    assert counts["ingestion_runs"] == 1


def test_ingest_preserves_identical_legitimate_lines_in_one_file(
    db: Database, tmp_path: Path
) -> None:
    line = "Mar 14 08:15:23 web-01 sshd[10]: Failed password for root from 198.51.100.1 port 1234 ssh2"
    log_file = tmp_path / "repeated.log"
    log_file.write_text(f"{line}\n{line}\n", encoding="utf-8")

    summary = ingest_file(db, log_file, log_type="ssh", default_year=2026)
    assert summary.lines_read == 2
    assert summary.inserted == 2
    assert db.fetch_table_counts()["ssh_events"] == 2


def test_ingest_two_different_files_with_overlapping_identical_lines(
    db: Database, tmp_path: Path
) -> None:
    shared_line = "Mar 14 08:15:23 web-01 sshd[10]: Failed password for root from 198.51.100.1 port 1234 ssh2"
    file_a = tmp_path / "host_a.log"
    file_b = tmp_path / "host_b.log"
    file_a.write_text(
        f"{shared_line}\nMar 14 08:15:24 web-01 sshd[10]: Accepted password for alice from 10.0.0.2 port 2200 ssh2\n",
        encoding="utf-8",
    )
    file_b.write_text(
        f"{shared_line}\nMar 14 08:15:25 web-02 sshd[20]: Accepted password for bob from 10.0.0.3 port 2201 ssh2\n",
        encoding="utf-8",
    )

    s1 = ingest_file(db, file_a, log_type="ssh", default_year=2026)
    s2 = ingest_file(db, file_b, log_type="ssh", default_year=2026)
    assert s1.inserted == 2
    assert s2.inserted == 2
    assert s1.run_id != s2.run_id
    assert db.fetch_table_counts()["ssh_events"] == 4


def test_ingest_force_reimports_completed_file(db: Database, tmp_path: Path) -> None:
    log_file = tmp_path / "force.log"
    log_file.write_text(
        "Mar 14 08:15:23 web-01 sshd[10]: Invalid user guest from 192.0.2.55 port 4000\n",
        encoding="utf-8",
    )
    first = ingest_file(db, log_file, log_type="ssh", default_year=2026)
    forced = ingest_file(db, log_file, log_type="ssh", default_year=2026, force=True)
    assert first.inserted == 1
    assert forced.inserted == 1
    assert forced.already_ingested is False
    assert db.fetch_table_counts()["ssh_events"] == 2
    assert db.fetch_table_counts()["ingestion_runs"] == 2


def test_interrupted_ingestion_resumes_without_duplicates(db: Database, tmp_path: Path) -> None:
    log_file = tmp_path / "large.log"
    lines = [
        f"Mar 14 08:15:{i:02d} web-01 sshd[100]: Failed password for user{i} from 198.51.100.5 port {3000 + i} ssh2"
        for i in range(10)
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Simulate an interruption on the second batch commit.
    real_commit = db.commit_ingestion_batch
    calls = {"count": 0}

    def flaky_commit(**kwargs):
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("Simulated crash during ingestion")
        return real_commit(**kwargs)

    db.commit_ingestion_batch = flaky_commit  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="Simulated crash"):
        ingest_file(db, log_file, log_type="ssh", default_year=2026, batch_size=3)

    runs_after_crash = db.fetch_ingestion_runs()
    assert len(runs_after_crash) == 1
    assert runs_after_crash[0]["status"] == "failed"
    assert runs_after_crash[0]["last_line_number"] == 3
    assert db.fetch_table_counts()["ssh_events"] == 3

    # Restore real commit and retry ingestion — should resume cleanly from line 4.
    db.commit_ingestion_batch = real_commit  # type: ignore[method-assign]
    resumed = ingest_file(db, log_file, log_type="ssh", default_year=2026, batch_size=3)
    assert resumed.run_id == runs_after_crash[0]["id"]
    assert resumed.resumed_from_line == 3
    assert resumed.inserted == 7
    assert db.fetch_table_counts()["ssh_events"] == 10

    runs_after_resume = db.fetch_ingestion_runs()
    assert runs_after_resume[0]["status"] == "completed"


def test_ingest_missing_file_raises(db: Database, tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        ingest_file(db, tmp_path / "does_not_exist.log", log_type="ssh")


def test_ingest_auto_detect_nginx_access(db: Database, tmp_path: Path) -> None:
    log_file = tmp_path / "access.log"
    log_file.write_text(
        '192.0.2.5 - - [14/Mar/2026:12:00:00 +0000] "GET /about HTTP/1.1" 200 420 "-" "curl/8.0"\n',
        encoding="utf-8",
    )
    summary = ingest_file(db, log_file, log_type="auto")
    assert summary.log_type == "nginx-access"
    assert summary.inserted == 1


def test_interrupted_ingestion_preserves_parse_errors_without_duplication(
    db: Database, tmp_path: Path
) -> None:
    log_file = tmp_path / "mixed.log"
    lines = [
        "Mar 14 08:15:01 web-01 sshd[10]: Failed password for u1 from 198.51.100.1 port 3001 ssh2",
        "MALFORMED LINE 2",
        "Mar 14 08:15:03 web-01 sshd[10]: Failed password for u2 from 198.51.100.1 port 3002 ssh2",
        "Mar 14 08:15:04 web-01 sshd[10]: Failed password for u3 from 198.51.100.1 port 3003 ssh2",
        "MALFORMED LINE 5",
        "Mar 14 08:15:06 web-01 sshd[10]: Failed password for u4 from 198.51.100.1 port 3004 ssh2",
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    real_commit = db.commit_ingestion_batch
    calls = {"count": 0}

    def flaky_commit(**kwargs):
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("Disk interrupted")
        return real_commit(**kwargs)

    db.commit_ingestion_batch = flaky_commit  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="Disk interrupted"):
        ingest_file(db, log_file, log_type="ssh", default_year=2026, batch_size=3)

    db.commit_ingestion_batch = real_commit  # type: ignore[method-assign]
    resumed = ingest_file(db, log_file, log_type="ssh", default_year=2026, batch_size=3)
    assert resumed.resumed_from_line == 3
    counts = db.fetch_table_counts()
    assert counts["ssh_events"] == 4
    assert counts["parse_errors"] == 2

