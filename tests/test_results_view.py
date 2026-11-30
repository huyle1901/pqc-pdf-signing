import json
import math
from pathlib import Path

import pytest

from pqc_sign import algorithms, plot_generator, results_view
from pqc_sign.algorithms import core_algorithms
from pqc_sign.csv_schema import write_csv
from pqc_sign.rejection import EXPECTED_ITERATIONS

SAMPLE = Path(__file__).resolve().parents[1] / "results" / "sample"
OPS = ("keygen", "sign", "verify")
ALGS = {"RSA-2048": "classical", "ML-DSA-44": "ml-dsa", "ML-DSA-65": "ml-dsa"}


def _summary(run_id, algs):
    rows = []
    for i, (alg, fam) in enumerate(algs.items()):
        for j, op in enumerate(OPS):
            rows.append(
                {
                    "run_id": run_id, "algorithm": alg, "family": fam, "nist_level": None,
                    "operation": op, "n": 20 + j, "mean_ms": 1.5 + i + j, "median_ms": 1.0 + i + j,
                    "stdev_ms": 0.1, "p5_ms": 0.5 + i, "p95_ms": 2.0 + i + j, "min_ms": 0.4,
                    "max_ms": 3.0, "pk_bytes": 100 + i, "sk_bytes": 200,
                    "sig_bytes": None if op == "keygen" else 300 + i,
                    "sig_bytes_min": None, "sig_bytes_max": None,
                }
            )  # fmt: skip
    return rows


def _rejections(run_id, counts):
    rows = []
    for alg, expected in EXPECTED_ITERATIONS.items():
        for s, c in enumerate(counts):
            rows.append(
                {"run_id": run_id, "algorithm": alg, "sample": s, "iterations": c,
                 "expected_iterations": expected}
            )  # fmt: skip
    return rows


def _filesize(run_id):
    rows = []
    for it, total in enumerate((1.0, 3.0, 2.0)):
        rows.append(
            {"run_id": run_id, "algorithm": "ML-DSA-44", "mode": "pure", "operation": "sign",
             "file_label": "100KB", "file_bytes": 102408, "iteration": it,
             "t_read_ms": 0.1 * (it + 1),
             "t_hash_ms": None, "t_crypto_ms": total - 0.1, "t_total_ms": total}
        )  # fmt: skip
    return rows


def _bloat(run_id):
    return [
        {"run_id": run_id, "input_file": "c.pdf", "algorithm": "ML-DSA-44", "encoding": enc,
         "original_bytes": 1000, "signed_bytes": 1000 + add, "added_bytes": add,
         "bloat_pct": add / 10, "sig_raw_bytes": 2420, "sig_encoded_bytes": 3228,
         "pk_raw_bytes": 1312, "verify_status": "VALID"}
        for enc, add in (("base64", 5000), ("binary", 4000))
    ]  # fmt: skip


def make_run(root, run_id, created="2026-11-11T01:00:00Z", complete=True, algs=None, counts=None):
    d = root / run_id
    d.mkdir(parents=True)
    env = {"run_id": run_id, "profile": {"name": "quick"}, "timestamp_utc": created, "cpu": "X"}
    (d / "env.json").write_text(json.dumps(env))
    write_csv(d / "exp1_summary.csv", _summary(run_id, algs or ALGS))
    write_csv(d / "exp1_mldsa_rejections.csv", _rejections(run_id, counts or [1, 2, 2, 3, 5]))
    write_csv(d / "exp2_filesize_impact.csv", _filesize(run_id))
    if complete:
        write_csv(d / "exp3_pdf_bloat.csv", _bloat(run_id))
    return d


def test_default_run_is_newest_complete_real_run(tmp_path):
    make_run(tmp_path, "old", created="2026-11-10T01:00:00Z")
    make_run(tmp_path, "new", created="2026-11-12T01:00:00Z")
    assert [r["run_id"] for r in results_view.list_runs(tmp_path)] == ["new", "old"]
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "new"
    assert results_view.load_run(tmp_path, "old")["run"]["profile"] == "quick"


def test_incomplete_run_is_listed_but_not_default(tmp_path):
    make_run(tmp_path, "done", created="2026-11-10T01:00:00Z")
    make_run(tmp_path, "partial", created="2026-11-12T01:00:00Z", complete=False)
    runs = {r["run_id"]: r for r in results_view.list_runs(tmp_path)}
    assert runs["partial"]["complete"] is False and runs["done"]["complete"] is True
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "done"
    partial = results_view.load_run(tmp_path, "partial")
    assert partial["bloat"] == [] and partial["size_speed"]


def test_sample_used_only_without_real_runs_and_flagged(tmp_path):
    sample = tmp_path / "sample"
    sample.mkdir()
    for name in SAMPLE.glob("*.csv"):
        (sample / name.name).write_bytes(name.read_bytes())
    (tmp_path / "ui-screenshots").mkdir()
    only = results_view.load_run(tmp_path, None)
    assert only["run"]["sample"] is True and only["run"]["run_id"] == "sample"
    assert [r["run_id"] for r in results_view.list_runs(tmp_path)] == ["sample"]
    make_run(tmp_path, "real")
    real = results_view.load_run(tmp_path, None)
    assert real["run"]["sample"] is False and real["run"]["run_id"] == "real"
    assert [r["run_id"] for r in results_view.list_runs(tmp_path)] == ["real", "sample"]


def test_no_results_raises_key_error(tmp_path):
    assert results_view.list_runs(tmp_path / "missing") == []
    with pytest.raises(KeyError):
        results_view.load_run(tmp_path, None)
    make_run(tmp_path, "partial", complete=False)
    with pytest.raises(KeyError):
        results_view.load_run(tmp_path, None)


def test_unreadable_env_is_not_listed(tmp_path):
    d = tmp_path / "broken"
    d.mkdir()
    (d / "env.json").write_text("{not json")
    assert results_view.list_runs(tmp_path) == []


def test_size_speed_matches_exp1_summary_medians(tmp_path):
    make_run(tmp_path, "r")
    data = results_view.load_run(tmp_path, "r")
    by = {p["algorithm"]: p for p in data["size_speed"]}
    assert list(by) == ["RSA-2048", "ML-DSA-44", "ML-DSA-65"]  # registry order
    p = by["ML-DSA-44"]
    assert (p["family"], p["pk_bytes"], p["sig_bytes"]) == ("ml-dsa", 101, 301)
    assert p["keygen"] == {"median_ms": 2.0, "p5_ms": 1.5, "p95_ms": 3.0, "n": 20}
    assert p["sign"]["median_ms"] == 3.0 and p["verify"]["n"] == 22
    flat = {(o["algorithm"], o["operation"]): o for o in data["operations"]}
    assert flat[("RSA-2048", "verify")]["median_ms"] == 3.0
    assert flat[("RSA-2048", "verify")]["family"] == "classical"
    assert len(data["operations"]) == 9


def test_rejection_model_is_geometric_with_fips_mean(tmp_path):
    counts = [1, 2, 2, 3, 5, 60]
    make_run(tmp_path, "r", counts=counts)
    rej = results_view.load_run(tmp_path, "r")["rejections"]
    assert set(rej) == set(EXPECTED_ITERATIONS)
    r = rej["ML-DSA-65"]
    assert r["samples"] == 6 and r["expected"] == 5.1
    assert r["mean"] == pytest.approx(sum(counts) / 6)
    assert r["histogram"][2] == 2 and r["histogram"][4] == 0 and r["histogram"][60] == 1
    assert sorted(r["histogram"]) == sorted(r["model"]) == list(range(1, 61))
    p = 1 / 5.1
    assert r["model"][1] == pytest.approx(p)
    assert r["model"][3] / r["model"][2] == pytest.approx(1 - p)
    assert sum(k * v for k, v in r["model"].items()) == pytest.approx(5.1, abs=1e-3)


def test_filesize_and_bloat_aggregates(tmp_path):
    make_run(tmp_path, "r")
    data = results_view.load_run(tmp_path, "r")
    (row,) = data["filesize"]
    assert row["algorithm"] == "ML-DSA-44" and row["file_label"] == "100KB"
    assert (row["mode"], row["operation"], row["file_bytes"], row["n"]) == (
        "pure",
        "sign",
        102408,
        3,
    )
    assert row["t_total_ms"] == 2.0 and row["t_read_ms"] == pytest.approx(0.2)
    assert row["t_hash_ms"] is None and row["t_crypto_ms"] == pytest.approx(1.9)
    assert {(b["encoding"], b["added_bytes"], b["bloat_pct"]) for b in data["bloat"]} == {
        ("base64", 5000, 500.0),
        ("binary", 4000, 400.0),
    }


def test_missing_algorithms_reported(tmp_path):
    make_run(tmp_path, "r")
    missing = results_view.load_run(tmp_path, "r")["missing_algorithms"]
    core = [a.name for a in core_algorithms()]
    assert missing == [n for n in core if n not in ALGS]
    assert "Composite-ML-DSA-65-ECDSA-P256" in missing
    assert "HashSLH-DSA-SHA2-128f" not in missing  # not a core algorithm


@pytest.mark.parametrize("run_id", ["nope", "../x", "..", "/etc", "r/../r", "ui-screenshots"])
def test_unknown_or_traversal_run_404(tmp_path, run_id):
    make_run(tmp_path, "r")
    with pytest.raises(KeyError):
        results_view.load_run(tmp_path, run_id)


def test_palette_single_source(tmp_path):
    assert plot_generator.FAMILY_COLORS is algorithms.FAMILY_COLORS
    make_run(tmp_path, "r")
    assert results_view.load_run(tmp_path, "r")["families"] == algorithms.FAMILY_COLORS


def test_no_nan_or_inf_in_payload(tmp_path):
    d = make_run(tmp_path, "r")
    rows = _summary("r", ALGS)
    rows[1]["median_ms"] = "nan"
    rows[2]["p95_ms"] = "inf"
    for row in rows[:3]:
        row["pk_bytes"] = None
    write_csv(d / "exp1_summary.csv", rows)
    data = results_view.load_run(tmp_path, "r")
    text = json.dumps(data, allow_nan=False)  # raises on NaN / Infinity
    assert "NaN" not in text and "Infinity" not in text
    rsa = data["size_speed"][0]
    assert rsa["sign"]["median_ms"] is None and rsa["verify"]["p95_ms"] is None
    assert rsa["pk_bytes"] is None


def test_committed_sample_shapes():
    runs = results_view.list_runs(SAMPLE.parent)
    sample = next(r for r in runs if r["run_id"] == "sample")
    assert sample == {
        "run_id": "sample", "created": None, "profile": None, "complete": True, "sample": True
    }  # fmt: skip
    data = results_view.load_run(SAMPLE.parent, "sample")
    assert math.isfinite(data["size_speed"][0]["sign"]["median_ms"])
    assert data["missing_algorithms"] == [] or all(
        isinstance(n, str) for n in data["missing_algorithms"]
    )
    assert set(data["rejections"]) == set(EXPECTED_ITERATIONS)
    assert data["filesize"] and data["bloat"]
    json.dumps(data, allow_nan=False)
