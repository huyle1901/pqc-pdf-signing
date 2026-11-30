"""Read-only view of benchmark result directories for the web dashboard (design spec S10).

Every number comes from the run's CSV files. The only computation is limited to medians, means,
counts, the per-row hashing share of exp2 (median of t_hash / t_total) and the geometric model
curve of the ML-DSA rejection-sampling loop. A run directory that holds the committed FAKE
sample is flagged ``sample`` and is only the default when no real run exists. "Sample" is a
property of the data (a CSV row with ``csv_schema.SAMPLE_RUN_ID``), never of the directory
name. Empty CSV cells become ``None`` so the payload is always valid JSON.

Completeness rule (one place: ``REQUIRED_FILES``): a run is complete when none of those files is
missing. ``env.json`` is not required for the committed sample, which has none. Missing files are
reported as ``missing_files`` and, with the unfinished-run cause, as ``incomplete_reasons`` in
the run list and in the payload; an incomplete run loads with
empty sections for the CSVs it lacks. Default run: the newest complete real run, else the newest
real run (incomplete), else the sample.

Errors: ``UnknownRun`` (a ``LookupError``) is raised only for a run id that is not listed.
``RunDataError`` (a ``ValueError``) names the file whose content is malformed.
"""

from __future__ import annotations

import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from pqc_sign.algorithms import ALGORITHMS, core_algorithms
from pqc_sign.csv_schema import first_run_id, is_sample_run_id, read_csv
from pqc_sign.rejection import EXPECTED_ITERATIONS

# Files that make a run complete: env.json plus the CSVs behind every dashboard view.
REQUIRED_FILES = (
    "env.json",
    "exp1_summary.csv",
    "exp1_mldsa_rejections.csv",
    "exp2_filesize_impact.csv",
    "exp3_pdf_bloat.csv",
)
MODEL_LABEL = "geometric, p = 1/E[k] (FIPS 204 Table 1)"
# env.json fields shown in the run header and the type each must have (anything else is dropped)
ENV_FIELDS = {
    "machine_model": str,
    "cpu": str,
    "cores": int,
    "memory_bytes": int,
    "os": str,
    "timestamp_utc": str,
}
# Largest number of signing attempts for one signature that a run may report: FIPS 204 expects
# 4 to 6 on average, so a larger value is corrupt data (and would build an enormous model table).
MAX_ATTEMPTS = 1000
_ORDER = {a.name: i for i, a in enumerate(ALGORITHMS)}


class UnknownRun(LookupError):
    """The requested run id is not one of the listed runs."""


class RunDataError(ValueError):
    """A result file is malformed; the message names the file."""


def _env(run_dir: Path) -> dict | None:
    """The run's env.json as a dict (None when absent, unreadable or not a JSON object)."""
    try:
        env = json.loads((run_dir / "env.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return env if isinstance(env, dict) else None


def _env_fields(env: dict) -> dict:
    """The displayable machine fields, each of its expected type (so the payload is valid JSON)."""
    return {
        k: env[k]
        for k, kind in ENV_FIELDS.items()
        if isinstance(env.get(k), kind) and not isinstance(env.get(k), bool)
    }


def _is_sample(run_dir: Path) -> bool:
    """A run is the FAKE sample when its CSV rows carry the sample run id (not by its name)."""
    return any(
        is_sample_run_id(first_run_id(run_dir / n)) for n in REQUIRED_FILES if n.endswith(".csv")
    )


def _entry(run_dir: Path) -> dict | None:
    sample = _is_sample(run_dir)
    raw = _env(run_dir)
    if raw is None and not sample:
        return None
    env = raw or {}
    missing = [
        n
        for n in REQUIRED_FILES
        if not (run_dir / n).is_file() and not (sample and n == "env.json")
    ]
    profile = env.get("profile")
    name = profile.get("name") if isinstance(profile, dict) else None
    created = env.get("timestamp_utc")
    # a run still being written (or interrupted) has no ``completed: true``; sample data is exempt
    finished = sample or env.get("completed") is True
    reasons = [f"{n} missing" for n in missing]
    if not finished:
        reasons.append("run not completed (env.json completed is not true)")
    return {
        "run_id": run_dir.name,
        "created": created if isinstance(created, str) else None,
        "profile": name if isinstance(name, str) else None,
        "complete": not reasons,
        "completed": finished,
        "sample": sample,
        "missing_files": missing,
        "incomplete_reasons": reasons,  # the one place that says why a run is incomplete
    }


def list_runs(results_dir: Path) -> list[dict]:
    """Runs found under ``results_dir``, newest first (samples last)."""
    results_dir = Path(results_dir)
    if not results_dir.is_dir():
        return []
    root = results_dir.resolve()
    entries = [
        e
        for d in results_dir.iterdir()
        if d.is_dir() and not d.is_symlink() and d.resolve().parent == root and (e := _entry(d))
    ]
    return sorted(
        entries, key=lambda e: (not e["sample"], e["created"] or "", e["run_id"]), reverse=True
    )


def _pick(runs: list[dict], run_id: str | None) -> dict:
    if run_id is not None:
        for r in runs:
            if r["run_id"] == run_id:
                return r
        raise UnknownRun(f"unknown run {run_id!r}")
    if not runs:
        raise UnknownRun("no results found")
    # ``runs`` is newest first and min() keeps the first of equals: the newest complete real
    # run, else the newest real run (its missing files are shown), else the sample.
    return min(runs, key=lambda r: (r["sample"], not r["complete"]))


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
    return sorted(out, key=_order)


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
                "sig_bytes_min": None,
                "sig_bytes_max": None,
            },
        )
        p["pk_bytes"] = _int(r["pk_bytes"]) if p["pk_bytes"] is None else p["pk_bytes"]
        if r["operation"] == "sign":
            # exp1_summary holds the mean over the signatures (a decimal for ECDSA and hybrids)
            p["sig_bytes"] = _num(r["sig_bytes"])
            p["sig_bytes_min"] = _int(r["sig_bytes_min"])
            p["sig_bytes_max"] = _int(r["sig_bytes_max"])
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
        if alg not in EXPECTED_ITERATIONS:
            raise ValueError(f"unknown ML-DSA parameter set {alg!r}")
        counts = by_alg[alg]
        if min(counts) < 1:
            raise ValueError(f"{alg}: signing attempts must be at least 1")
        if max(counts) > MAX_ATTEMPTS:
            raise ValueError(f"{alg}: more than {MAX_ATTEMPTS} signing attempts for one signature")
        n = len(counts)
        expected = EXPECTED_ITERATIONS[alg]
        top = max(counts)
        tally = Counter(counts)
        p = 1 / expected
        out[alg] = {
            "samples": n,
            "mean": statistics.fmean(counts),
            "expected": expected,
            "model": MODEL_LABEL,
            "rows": [
                {
                    "k": k,
                    "count": tally.get(k, 0),
                    "model_expected_count": n * (1 - p) ** (k - 1) * p,
                }
                for k in range(1, top + 1)
            ],
            "model_tail_count": n * (1 - p) ** top,  # expected signatures needing more than top
        }
    return out


def _filesize(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["algorithm"], r["mode"], r["operation"], r["file_label"])].append(r)

    def med(sel: list[dict], column: str) -> float | None:
        values = [v for r in sel if (v := _num(r[column])) is not None]
        return statistics.median(values) if values else None

    def share(sel: list[dict]) -> float | None:
        """Median over rows of t_hash / t_total (rows with a positive total and a hash time)."""
        values = [
            h / t
            for r in sel
            if (t := _num(r["t_total_ms"])) is not None
            and t > 0
            and (h := _num(r["t_hash_ms"])) is not None
        ]
        return statistics.median(values) if values else None

    out = []
    for (alg, mode, op, label), group in groups.items():
        # n, every median and the hash share are computed over exactly these rows: the ones with
        # a positive total (all rows of a group that has none)
        sel = [r for r in group if (_num(r["t_total_ms"]) or 0) > 0] or group
        out.append(
            {
                "algorithm": alg,
                "mode": mode,
                "operation": op,
                "file_label": label,
                "file_bytes": _int(sel[0]["file_bytes"]),
                "n": len(sel),
                "t_total_ms": med(sel, "t_total_ms"),
                "hash_share": share(sel),
                "t_read_ms": med(sel, "t_read_ms"),
                "t_hash_ms": med(sel, "t_hash_ms"),
                "t_crypto_ms": med(sel, "t_crypto_ms"),
            }
        )
    return sorted(out, key=_order)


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
    return sorted(out, key=_order)


def _read(run_dir: Path, name: str) -> list[dict[str, str]]:
    """One CSV's rows (empty when the file is absent); a malformed file is a RunDataError."""
    try:
        return _rows(run_dir, name)
    except ValueError as exc:
        raise RunDataError(f"{name}: {exc}") from exc


def _section(name: str, rows: list[dict[str, str]], build):
    """Build one section from a CSV's rows; unparsable content becomes a RunDataError.

    Only ValueError is data: a KeyError or TypeError is a bug and must surface.
    """
    try:
        return build(rows)
    except ValueError as exc:
        raise RunDataError(f"{name}: {exc}") from exc


def load_run(results_dir: Path, run_id: str | None) -> dict:
    """Dashboard payload for one run (default: see the module docstring).

    ``run_id`` must be one of :func:`list_runs`; anything else raises :class:`UnknownRun`.
    """
    results_dir = Path(results_dir)
    entry = _pick(list_runs(results_dir), run_id)
    run_dir = results_dir / entry["run_id"]
    summary = _read(run_dir, "exp1_summary.csv")
    present = {r["algorithm"] for r in summary}
    return {
        "run": {**entry, **_env_fields(_env(run_dir) or {})},
        "size_speed": _section("exp1_summary.csv", summary, _size_speed),
        "operations": _section("exp1_summary.csv", summary, _operations),
        "rejections": _section(
            "exp1_mldsa_rejections.csv", _read(run_dir, "exp1_mldsa_rejections.csv"), _rejections
        ),
        "filesize": _section(
            "exp2_filesize_impact.csv", _read(run_dir, "exp2_filesize_impact.csv"), _filesize
        ),
        "bloat": _section("exp3_pdf_bloat.csv", _read(run_dir, "exp3_pdf_bloat.csv"), _bloat),
        "missing_files": entry["missing_files"],
        "incomplete_reasons": entry["incomplete_reasons"],
        "missing_algorithms": [a.name for a in core_algorithms() if a.name not in present],
    }
