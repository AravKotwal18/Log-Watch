"""Configuration management for LogWatch."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LogWatchConfig:
    """Application configuration loaded from environment variables or defaults."""

    db_path: Path = Path("data/logwatch.db")
    reports_dir: Path = Path("reports")
    failed_threshold: int = 5
    window_minutes: int = 10
    error_rate_threshold: float = 0.4
    min_requests: int = 10
    default_year: int = 2026
    batch_size: int = 2000
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> LogWatchConfig:
        """Build configuration using environment variables with sensible defaults."""
        return cls(
            db_path=Path(os.getenv("LOGWATCH_DB_PATH", "data/logwatch.db")),
            reports_dir=Path(os.getenv("LOGWATCH_REPORTS_DIR", "reports")),
            failed_threshold=_parse_int_env("LOGWATCH_FAILED_THRESHOLD", 5, minimum=1),
            window_minutes=_parse_int_env("LOGWATCH_WINDOW_MINUTES", 10, minimum=1),
            error_rate_threshold=_parse_float_env(
                "LOGWATCH_ERROR_RATE_THRESHOLD", 0.4, minimum=0.0, maximum=1.0
            ),
            min_requests=_parse_int_env("LOGWATCH_MIN_REQUESTS", 10, minimum=1),
            default_year=_parse_int_env("LOGWATCH_DEFAULT_YEAR", 2026, minimum=1970),
            batch_size=_parse_int_env("LOGWATCH_BATCH_SIZE", 2000, minimum=1),
            log_level=os.getenv("LOGWATCH_LOG_LEVEL", "INFO").upper(),
        )


def _parse_int_env(name: str, default: int, *, minimum: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}.") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}.")
    return value


def _parse_float_env(
    name: str, default: float, *, minimum: float, maximum: float
) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got {raw!r}.") from exc
    if not (minimum <= value <= maximum):
        raise ValueError(
            f"Environment variable {name} must be between {minimum} and {maximum}, got {value}."
        )
    return value


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger for CLI execution."""
    numeric_level = getattr(logging, level.upper(), None)
    if not isinstance(numeric_level, int):
        numeric_level = logging.INFO
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
