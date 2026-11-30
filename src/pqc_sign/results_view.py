"""Read-only view of benchmark result directories for the web dashboard (design spec S10).

Every number comes from the run's CSV files. The only computation is limited to medians, means,
counts and the geometric model curve of the ML-DSA rejection-sampling loop. A run directory
that holds the committed FAKE sample is flagged ``sample`` and is only the default when no real
run exists. Empty CSV cells become ``None`` so the payload is always valid JSON.
"""

from __future__ import annotations

import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from pqc_sign.algorithms import ALGORITHMS, FAMILY_COLORS, core_algorithms
from pqc_sign.csv_schema import read_csv
from pqc_sign.rejection import EXPECTED_ITERATIONS

SAMPLE_DIR = "sample"
# CSVs the dashboard needs for experiments 1 and 3 (and the exp 2 file-size views).
REQUIRED_CSVS = (
    "exp1_summary.csv",
    "exp1_mldsa_rejections.csv",
    "exp2_filesize_impact.csv",
    "exp3_pdf_bloat.csv",
)
ENV_KEYS = ("machine_model", "cpu", "cores", "memory_bytes", "os", "timestamp_utc")
_ORDER = {a.name: i for i, a in enumerate(ALGORITHMS)}


def _env(run_dir: Path) -> dict | None:
    try:
        return json.loads((run_dir / "env.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _entry(run_dir: Path) -> dict | None:
    sample = run_dir.name == SAMPLE_DIR
    env = _env(run_dir)
    if env is None and not sample:
        return None
    env = env or {}
    complete = all((run_dir / name).is_file() for name in REQUIRED_CSVS) and (sample or bool(env))
    profile = env.get("profile")
    return {
        "run_id": run_dir.name,
        "created": env.get("timestamp_utc"),
        "profile": profile.get("name") if isinstance(profile, dict) else None,
        "complete": complete,
        "sample": sample,
    }


def list_runs(results_dir: Path) -> list[dict]:
    """Runs found under ``results_dir``, newest first (the sample, which has no date, last)."""
    results_dir = Path(results_dir)
    if not results_dir.is_dir():
        return []
    entries = [e for d in results_dir.iterdir() if d.is_dir() and (e := _entry(d))]
    return sorted(entries, key=lambda e: (e["created"] or "", e["run_id"]), reverse=True)


def _pick(runs: list[dict], run_id: str | None) -> dict:
    if run_id is not None:
        for r in runs:
            if r["run_id"] == run_id:
                return r
        raise KeyError(f"unknown run {run_id!r}")
    for want_sample in (False, True):
        for r in runs:
            if r["complete"] and r["sample"] is want_sample:
                return r
    raise KeyError("no complete results found")


def _num(text: str) -> float | None:
    """CSV cell to a finite float; empty, NaN and infinite cells are None."""
    if text == "":
        return None
    value = float(text)
    return value if math.isfinite(value) else None


def _int(text: str) -> int | None:
    value = _num(text)
    return None if value is None else int(value)


def _rows(run_dir: Path, name: str) -> list[dict[str, str]]:
    path = run_dir / name
    return read_csv(path) if path.is_file() else []


def _order(row: dict) -> int:
    return _ORDER.get(row["algorithm"], len(_ORDER))


def _operations(rows: list[dict]) -> list[dict]:
    out = [
        {
            "algorithm": r["algorithm"],
            "family": r["family"],
            "operation": r["operation"],
            "n": _int(r["n"]),
            "mean_ms": _num(r["mean_ms"]),
            "median_ms": _num(r["median_ms"]),
            "p5_ms": _num(r["p5_ms"]),
            "p95_ms": _num(r["p95_ms"]),
        }
        for r in rows
    ]
    return sorted(out, key=lambda o: _ORDER.get(o["algorithm"], len(_ORDER)))


def _size_speed(rows: list[dict]) -> list[dict]:
    points: dict[str, dict] = {}
    for r in sorted(rows, key=_order):
        p = points.setdefault(
            r["algorithm"],
            {
                "algorithm": r["algorithm"],
                "family": r["family"],
                "pk_bytes": None,
                "sig_bytes": None,
            },
        )
        p["pk_bytes"] = _int(r["pk_bytes"]) if p["pk_bytes"] is None else p["pk_bytes"]
        if r["operation"] == "sign":
            p["sig_bytes"] = _int(r["sig_bytes"])
        p[r["operation"]] = {
            "median_ms": _num(r["median_ms"]),
            "p5_ms": _num(r["p5_ms"]),
            "p95_ms": _num(r["p95_ms"]),
            "n": _int(r["n"]),
        }
    return list(points.values())


def _rejections(rows: list[dict]) -> dict[str, dict]:
    by_alg: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        by_alg[r["algorithm"]].append(int(r["iterations"]))
    out = {}
    for alg in sorted(by_alg, key=lambda a: _ORDER.get(a, len(_ORDER))):
        counts = by_alg[alg]
        expected = EXPECTED_ITERATIONS[alg]
        top = max(counts)
        tally = Counter(counts)
        p = 1 / expected
        out[alg] = {
            "samples": len(counts),
            "mean": statistics.fmean(counts),
            "expected": expected,
            "histogram": {k: tally.get(k, 0) for k in range(1, top + 1)},
            "model": {k: (1 - p) ** (k - 1) * p for k in range(1, top + 1)},
        }
    return out


def _filesize(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["algorithm"], r["mode"], r["operation"], r["file_label"])].append(r)

    def med(sel: list[dict], column: str) -> float | None:
        values = [v for r in sel if (v := _num(r[column])) is not None]
        return statistics.median(values) if values else None

    out = []
    for (alg, mode, op, label), sel in groups.items():
        out.append(
            {
                "algorithm": alg,
                "mode": mode,
                "operation": op,
                "file_label": label,
                "file_bytes": _int(sel[0]["file_bytes"]),
                "n": len(sel),
                "t_total_ms": med(sel, "t_total_ms"),
                "t_read_ms": med(sel, "t_read_ms"),
                "t_hash_ms": med(sel, "t_hash_ms"),
                "t_crypto_ms": med(sel, "t_crypto_ms"),
            }
        )
    return sorted(out, key=lambda o: _ORDER.get(o["algorithm"], len(_ORDER)))


def _bloat(rows: list[dict]) -> list[dict]:
    out = [
        {
            "input_file": r["input_file"],
            "algorithm": r["algorithm"],
            "encoding": r["encoding"],
            "original_bytes": _int(r["original_bytes"]),
            "added_bytes": _int(r["added_bytes"]),
            "bloat_pct": _num(r["bloat_pct"]),
            "verify_status": r["verify_status"],
        }
        for r in rows
    ]
    return sorted(out, key=lambda o: _ORDER.get(o["algorithm"], len(_ORDER)))


def load_run(results_dir: Path, run_id: str | None) -> dict:
    """Dashboard payload for one run (default: newest complete real run, else the sample).

    ``run_id`` must be one of :func:`list_runs`; anything else raises ``KeyError``.
    """
    results_dir = Path(results_dir)
    entry = _pick(list_runs(results_dir), run_id)
    run_dir = results_dir / entry["run_id"]
    summary = _rows(run_dir, "exp1_summary.csv")
    present = {r["algorithm"] for r in summary}
    env = _env(run_dir) or {}
    return {
        "run": {**entry, **{k: env[k] for k in ENV_KEYS if k in env}},
        "families": FAMILY_COLORS,
        "size_speed": _size_speed(summary),
        "operations": _operations(summary),
        "rejections": _rejections(_rows(run_dir, "exp1_mldsa_rejections.csv")),
        "filesize": _filesize(_rows(run_dir, "exp2_filesize_impact.csv")),
        "bloat": _bloat(_rows(run_dir, "exp3_pdf_bloat.csv")),
        "missing_algorithms": [a.name for a in core_algorithms() if a.name not in present],
    }
