"""Frozen CSV schemas shared with the evaluation team (TV3).

Every CSV the project produces is written through :func:`write_csv`, which enforces the
exact column set and order below. Changing a schema means updating
``docs/csv-data-dictionary.md`` and ``results/sample/`` too (see AGENTS.md).

Conventions: UTF-8, comma-separated, "." decimal, times in ms (float), sizes in bytes
(int), empty cell = not applicable.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable, Mapping
from pathlib import Path

SAMPLE_RUN_ID = "SAMPLE-FAKE"


def is_sample_run_id(run_id: str | None) -> bool:
    """True for the run id of the FAKE sample data (the one rule for figures and dashboard)."""
    return run_id == SAMPLE_RUN_ID


SCHEMAS: dict[str, tuple[str, ...]] = {
    "exp1_raw.csv": (
        "run_id", "algorithm", "family", "nist_level", "operation", "iteration",
        "time_ms", "sig_bytes",
    ),
    "exp1_summary.csv": (
        "run_id", "algorithm", "family", "nist_level", "operation", "n",
        "mean_ms", "median_ms", "stdev_ms", "p5_ms", "p95_ms", "min_ms", "max_ms",
        "pk_bytes", "sk_bytes", "sig_bytes", "sig_bytes_min", "sig_bytes_max",
    ),
    "exp1_mldsa_distribution.csv": ("run_id", "algorithm", "sample", "sign_time_ms"),
    "exp1_mldsa_rejections.csv": (
        "run_id", "algorithm", "sample", "iterations", "expected_iterations",
    ),
    "exp2_filesize_impact.csv": (
        "run_id", "algorithm", "mode", "operation", "file_label", "file_bytes",
        "iteration", "t_read_ms", "t_hash_ms", "t_crypto_ms", "t_total_ms",
    ),
    "exp2_memory.csv": (
        "run_id", "algorithm", "mode", "file_label", "file_bytes",
        "baseline_rss_bytes", "peak_rss_bytes", "delta_rss_bytes", "wall_ms",
    ),
    "exp2_sha2_vs_shake.csv": (
        "run_id", "algorithm", "hash_family", "variant", "operation", "n",
        "mean_ms", "median_ms", "stdev_ms",
    ),
    "exp3_pdf_bloat.csv": (
        "run_id", "input_file", "algorithm", "encoding", "original_bytes", "signed_bytes",
        "added_bytes", "bloat_pct", "sig_raw_bytes", "sig_encoded_bytes", "pk_raw_bytes",
        "verify_status",
    ),
}  # fmt: skip


def _schema_for(path: Path) -> tuple[str, ...]:
    try:
        return SCHEMAS[path.name]
    except KeyError:
        raise ValueError(f"no CSV schema for {path.name!r}; known: {', '.join(SCHEMAS)}") from None


def _cell(value: object) -> object:
    return "" if value is None else value


def write_csv(path: Path, rows: Iterable[Mapping[str, object]]) -> int:
    """Write rows with exactly the schema columns for ``path.name``. Returns rows written."""
    path = Path(path)
    columns = _schema_for(path)
    expected = set(columns)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(columns)
        for row in rows:
            keys = set(row)
            if keys != expected:
                missing = sorted(expected - keys)
                extra = sorted(keys - expected)
                raise ValueError(f"{path.name}: missing columns {missing}, extra columns {extra}")
            writer.writerow([_cell(row[c]) for c in columns])
            count += 1
    return count


def read_csv(path: Path) -> list[dict[str, str]]:
    path = Path(path)
    columns = _schema_for(path)
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if tuple(reader.fieldnames or ()) != columns:
            raise ValueError(f"{path.name}: unexpected header {reader.fieldnames}")
        rows = list(reader)
    for number, row in enumerate(rows, start=2):  # DictReader pads short rows with None
        if None in row or None in row.values():
            raise ValueError(f"{path.name}: line {number} does not have {len(columns)} fields")
    return rows


def first_run_id(path: Path) -> str | None:
    """``run_id`` of the first data row of a result CSV (None if unreadable or empty)."""
    try:
        with Path(path).open(encoding="utf-8", newline="") as f:
            row = next(csv.DictReader(f), None)
    except (OSError, UnicodeDecodeError, csv.Error):
        return None
    return row.get("run_id") if row else None
