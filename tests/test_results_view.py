import json
import math
import shutil
from pathlib import Path

import pytest
from _results_fixtures import ALGS, _filesize, _rejections, _summary, make_run

from pqc_sign import algorithms, csv_schema, plot_generator, results_view
from pqc_sign.algorithms import core_algorithms
from pqc_sign.csv_schema import write_csv
from pqc_sign.rejection import EXPECTED_ITERATIONS

SAMPLE = Path(__file__).resolve().parents[1] / "results" / "sample"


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
    with pytest.raises(results_view.UnknownRun):
        results_view.load_run(tmp_path, None)


def test_default_prefers_an_incomplete_real_run_over_the_sample(tmp_path):
    shutil.copytree(SAMPLE, tmp_path / "sample", ignore=shutil.ignore_patterns("figures"))
    make_run(tmp_path, "old-partial", created="2026-11-10T01:00:00Z", complete=False)
    make_run(tmp_path, "new-partial", created="2026-11-12T01:00:00Z", complete=False)
    data = results_view.load_run(tmp_path, None)
    assert data["run"]["run_id"] == "new-partial" and data["run"]["sample"] is False
    assert data["missing_files"] == ["exp3_pdf_bloat.csv"]
    make_run(tmp_path, "done", created="2026-11-01T01:00:00Z")  # a complete run still wins
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "done"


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
    assert r["model"] == "geometric, p = 1/E[k] (FIPS 204 Table 1)"
    assert r["mean"] == pytest.approx(sum(counts) / 6)
    rows = r["rows"]
    assert [x["k"] for x in rows] == list(range(1, 61))
    assert {x["k"]: x["count"] for x in rows if x["count"]} == {1: 1, 2: 2, 3: 1, 5: 1, 60: 1}
    p = 1 / 5.1
    expected = [x["model_expected_count"] for x in rows]
    assert expected[0] == pytest.approx(6 * p)
    assert expected[2] / expected[1] == pytest.approx(1 - p)
    assert r["model_tail_count"] == pytest.approx(6 * (1 - p) ** 60)
    total = sum(expected) + r["model_tail_count"]
    assert total == pytest.approx(6)  # model mass is conserved
    mean = sum(x["k"] * x["model_expected_count"] for x in rows) / 6
    assert mean == pytest.approx(5.1, abs=1e-3)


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
    with pytest.raises(results_view.UnknownRun):
        results_view.load_run(tmp_path, run_id)


def test_palette_single_source(tmp_path):
    assert plot_generator.FAMILY_COLORS is algorithms.FAMILY_COLORS
    make_run(tmp_path, "r")
    assert "families" not in results_view.load_run(tmp_path, "r")  # served by /api/algorithms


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
        "run_id": "sample", "created": None, "profile": None, "complete": True, "completed": True,
        "sample": True, "missing_files": [], "incomplete_reasons": [],
    }  # fmt: skip
    data = results_view.load_run(SAMPLE.parent, "sample")
    assert math.isfinite(data["size_speed"][0]["sign"]["median_ms"])
    assert data["missing_algorithms"] == [] or all(
        isinstance(n, str) for n in data["missing_algorithms"]
    )
    assert set(data["rejections"]) == set(EXPECTED_ITERATIONS)
    assert data["filesize"] and data["bloat"]
    json.dumps(data, allow_nan=False)


def test_run_missing_only_rejections_is_listed_not_default(tmp_path):
    make_run(tmp_path, "done", created="2026-11-10T01:00:00Z")
    make_run(tmp_path, "newer", created="2026-11-12T01:00:00Z", skip=("exp1_mldsa_rejections.csv",))
    runs = {r["run_id"]: r for r in results_view.list_runs(tmp_path)}
    assert runs["newer"]["complete"] is False
    assert runs["newer"]["missing_files"] == ["exp1_mldsa_rejections.csv"]
    assert runs["done"]["missing_files"] == []
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "done"
    data = results_view.load_run(tmp_path, "newer")
    assert data["rejections"] == {} and data["size_speed"]
    assert data["missing_files"] == ["exp1_mldsa_rejections.csv"]
    assert data["run"]["missing_files"] == data["missing_files"]


def test_malformed_csv_names_the_file(tmp_path):
    d = make_run(tmp_path, "r")
    (d / "exp3_pdf_bloat.csv").write_text("not,the,header\n1,2,3\n")
    with pytest.raises(results_view.RunDataError, match="exp3_pdf_bloat.csv"):
        results_view.load_run(tmp_path, "r")
    d2 = make_run(tmp_path, "r2")
    rows = _summary("r2", ALGS)
    rows[0]["median_ms"] = "fast"
    write_csv(d2 / "exp1_summary.csv", rows)
    with pytest.raises(results_view.RunDataError, match="exp1_summary.csv"):
        results_view.load_run(tmp_path, "r2")
    d3 = make_run(tmp_path, "r3", skip=("exp1_mldsa_rejections.csv",))
    (d3 / "exp1_mldsa_rejections.csv").write_text(
        "run_id,algorithm,sample,iterations,expected_iterations\nx,ML-DSA-99,0,3,4\n"
    )
    with pytest.raises(results_view.RunDataError, match="ML-DSA-99"):
        results_view.load_run(tmp_path, "r3")


def test_lookup_bug_is_not_reported_as_unknown_run(tmp_path, monkeypatch):
    make_run(tmp_path, "r")

    def broken(rows):
        raise KeyError("bug")

    monkeypatch.setattr(results_view, "_size_speed", broken)
    with pytest.raises(KeyError) as info:
        results_view.load_run(tmp_path, "r")
    assert not isinstance(info.value, results_view.UnknownRun)


def test_symlinked_run_dirs_are_skipped(tmp_path):
    results = tmp_path / "results"
    make_run(results, "real")
    outside = make_run(tmp_path / "elsewhere", "stolen")
    (results / "link").symlink_to(outside, target_is_directory=True)
    assert [r["run_id"] for r in results_view.list_runs(results)] == ["real"]
    with pytest.raises(results_view.UnknownRun):
        results_view.load_run(results, "link")


def test_split_medians_use_rows_with_a_total(tmp_path):
    d = make_run(tmp_path, "r")
    rows = _filesize("r")
    rows[0]["t_total_ms"] = None
    rows[0]["t_read_ms"] = 99.0
    write_csv(d / "exp2_filesize_impact.csv", rows)
    (row,) = results_view.load_run(tmp_path, "r")["filesize"]
    # n counts the rows behind every median: the two with a total
    assert row["n"] == 2 and row["t_total_ms"] == 2.5 and row["t_read_ms"] == pytest.approx(0.25)


def test_hash_share_is_the_median_ratio_of_the_same_rows(tmp_path):
    d = make_run(tmp_path, "r")
    rows = _filesize("r")  # totals 1.0, 3.0, 2.0
    for r, h in zip(rows, (0.5, 0.3, 1.5), strict=True):
        r["t_hash_ms"] = h
        r["t_crypto_ms"] = r["t_total_ms"] - h
    rows.append({**rows[0], "iteration": 3, "t_total_ms": None, "t_hash_ms": 9.0})
    rows.append({**rows[0], "iteration": 4, "t_total_ms": 0.0, "t_hash_ms": 0.0})
    write_csv(d / "exp2_filesize_impact.csv", rows)
    (row,) = results_view.load_run(tmp_path, "r")["filesize"]
    # shares 0.5, 0.1, 0.75 of the rows with a positive total; the row without one is ignored
    assert row["hash_share"] == pytest.approx(0.5)
    # the rows without a positive total are ignored by the share and the medians alike
    assert row["n"] == 3 and row["t_total_ms"] == pytest.approx(2.0)


def test_hash_share_is_none_without_hash_times(tmp_path):
    make_run(tmp_path, "r")  # the fixture leaves t_hash_ms empty
    (row,) = results_view.load_run(tmp_path, "r")["filesize"]
    assert row["hash_share"] is None


def test_signature_size_is_the_mean_not_truncated(tmp_path):
    d = make_run(tmp_path, "r")
    rows = _summary("r", ALGS)
    for row in rows:
        if row["algorithm"] == "RSA-2048" and row["operation"] == "sign":
            row["sig_bytes"], row["sig_bytes_min"], row["sig_bytes_max"] = 70.6, 70, 72
    write_csv(d / "exp1_summary.csv", rows)
    data = results_view.load_run(tmp_path, "r")
    rsa = data["size_speed"][0]
    assert (rsa["sig_bytes"], rsa["sig_bytes_min"], rsa["sig_bytes_max"]) == (70.6, 70, 72)
    fixed = data["size_speed"][1]
    assert fixed["sig_bytes"] == 301 and fixed["sig_bytes_min"] is None


def test_sample_is_a_property_of_the_data_not_of_the_directory_name(tmp_path):
    copy = tmp_path / "copy-of-sample"
    shutil.copytree(SAMPLE, copy, ignore=shutil.ignore_patterns("figures"))
    (copy / "env.json").write_text(
        json.dumps({"timestamp_utc": "2026-12-01T00:00:00Z", "completed": True})
    )
    make_run(tmp_path, "real", created="2026-11-01T01:00:00Z")
    runs = {r["run_id"]: r for r in results_view.list_runs(tmp_path)}
    assert runs["copy-of-sample"]["sample"] is True and runs["real"]["sample"] is False
    # the sample sorts last whatever its date, and is never the default next to a real run
    assert [r["run_id"] for r in results_view.list_runs(tmp_path)] == ["real", "copy-of-sample"]
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "real"
    assert results_view.load_run(tmp_path, "copy-of-sample")["run"]["sample"] is True


def test_real_data_in_a_directory_named_sample_is_not_flagged(tmp_path):
    make_run(tmp_path, "sample")
    (run,) = results_view.list_runs(tmp_path)
    assert run["sample"] is False
    assert results_view.load_run(tmp_path, None)["run"]["sample"] is False


def test_sample_rule_is_shared_with_the_figures():
    assert csv_schema.is_sample_run_id(csv_schema.SAMPLE_RUN_ID)
    assert not csv_schema.is_sample_run_id("2026-11-11")
    assert plot_generator.is_sample_run_id is csv_schema.is_sample_run_id


def _write_env(d, content):
    (d / "env.json").write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.mark.parametrize("content", ["[1, 2]", '"text"', "7", "null"])
def test_env_that_is_not_an_object_is_unreadable(tmp_path, content):
    d = make_run(tmp_path, "r")
    _write_env(d, content)
    assert results_view.list_runs(tmp_path) == []


def test_env_values_are_coerced_and_filtered(tmp_path):
    d = make_run(tmp_path, "r")
    _write_env(
        d,
        '{"completed": true, "timestamp_utc": 20261111, "cores": NaN, "memory_bytes": Infinity,'
        ' "cpu": "M5", "os": ["x"], "profile": {"name": 3}}',
    )
    (run,) = results_view.list_runs(tmp_path)
    assert run["created"] is None and run["profile"] is None
    shown = results_view.load_run(tmp_path, "r")["run"]
    assert shown["cpu"] == "M5" and "cores" not in shown and "memory_bytes" not in shown
    assert "os" not in shown and "timestamp_utc" not in shown
    json.dumps(shown, allow_nan=False)


@pytest.mark.parametrize("completed", [False, None, "yes", 1])
def test_run_not_completed_is_incomplete(tmp_path, completed):
    make_run(tmp_path, "done", created="2026-11-10T01:00:00Z")
    d = make_run(tmp_path, "unfinished", created="2026-11-12T01:00:00Z")
    env = json.loads((d / "env.json").read_text())
    env["completed"] = completed
    _write_env(d, env)
    runs = {r["run_id"]: r for r in results_view.list_runs(tmp_path)}
    assert runs["unfinished"]["complete"] is False
    assert runs["unfinished"]["completed"] is False and runs["done"]["completed"] is True
    assert runs["unfinished"]["missing_files"] == []
    assert results_view.load_run(tmp_path, None)["run"]["run_id"] == "done"
    assert results_view.load_run(tmp_path, "unfinished")["run"]["completed"] is False


def test_ragged_csv_row_is_a_data_error_naming_the_file(tmp_path):
    d = make_run(tmp_path, "r")
    header = (d / "exp3_pdf_bloat.csv").read_text().splitlines()[0]
    (d / "exp3_pdf_bloat.csv").write_text(header + "\nx,y\n")
    with pytest.raises(results_view.RunDataError, match="exp3_pdf_bloat.csv"):
        results_view.load_run(tmp_path, "r")


def test_programming_errors_in_a_section_surface(tmp_path, monkeypatch):
    make_run(tmp_path, "r")

    def broken(rows):
        raise TypeError("bug")

    monkeypatch.setattr(results_view, "_bloat", broken)
    with pytest.raises(TypeError):
        results_view.load_run(tmp_path, "r")


def test_exp1_summary_is_read_once(tmp_path, monkeypatch):
    make_run(tmp_path, "r")
    reads = []
    real = results_view.read_csv
    monkeypatch.setattr(results_view, "read_csv", lambda p: reads.append(p.name) or real(p))
    results_view.load_run(tmp_path, "r")
    assert reads.count("exp1_summary.csv") == 1


def test_absurd_attempt_counts_are_a_data_error(tmp_path):
    d = make_run(tmp_path, "r")
    write_csv(
        d / "exp1_mldsa_rejections.csv", _rejections("r", [1, 2, results_view.MAX_ATTEMPTS + 1])
    )
    with pytest.raises(results_view.RunDataError, match="exp1_mldsa_rejections.csv"):
        results_view.load_run(tmp_path, "r")
    write_csv(d / "exp1_mldsa_rejections.csv", _rejections("r", [1, 0, 2]))
    with pytest.raises(results_view.RunDataError, match="at least 1"):
        results_view.load_run(tmp_path, "r")
    write_csv(d / "exp1_mldsa_rejections.csv", _rejections("r", [1, results_view.MAX_ATTEMPTS]))
    assert len(results_view.load_run(tmp_path, "r")["rejections"]["ML-DSA-44"]["rows"]) == 1000


def test_incomplete_reasons_are_produced_once_for_every_cause(tmp_path):
    d = make_run(tmp_path, "r", skip=("exp1_mldsa_rejections.csv",))
    env = json.loads((d / "env.json").read_text())
    env["completed"] = False
    _write_env(d, env)
    make_run(tmp_path, "ok")
    runs = {r["run_id"]: r for r in results_view.list_runs(tmp_path)}
    assert runs["ok"]["incomplete_reasons"] == []
    assert runs["r"]["incomplete_reasons"] == [
        "exp1_mldsa_rejections.csv missing",
        "run not completed (env.json completed is not true)",
    ]
    assert runs["r"]["complete"] is False
    assert (
        results_view.load_run(tmp_path, "r")["incomplete_reasons"]
        == runs["r"]["incomplete_reasons"]
    )


def test_sample_data_is_exempt_from_the_completed_requirement(tmp_path):
    copy = tmp_path / "copy"
    shutil.copytree(SAMPLE, copy, ignore=shutil.ignore_patterns("figures"))
    _write_env(copy, {"timestamp_utc": "2026-12-01T00:00:00Z"})  # no completed flag
    (run,) = results_view.list_runs(tmp_path)
    assert run["sample"] is True and run["complete"] is True and run["incomplete_reasons"] == []
