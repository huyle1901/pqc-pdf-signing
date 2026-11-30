import dataclasses
import gc
import json
import runpy
import subprocess
import sys

import pytest

from pqc_sign import benchmark_runner as br
from pqc_sign.fixtures import make_contract_pdf, make_synthetic_pdf

ALGS = ("ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128f")
TINY = br.Profile(
    name="tiny",
    warmup=1,
    iterations_fast=3,
    iterations_slh_f128=3,
    iterations_slh_slow=2,
    mldsa_samples=7,
    exp2_files={"100KB": 100 * 1024},
    exp2_iterations=2,
    exp2_memory=True,
    exp2_memory_files=("100KB",),
    exp3_inputs=("contract_demo.pdf",),
    algorithms=ALGS,
)


@pytest.fixture(scope="module")
def exp1_rows():
    return br.exp1(TINY, "test-run")


def test_full_and_quick_profiles_match_spec():
    full = br.PROFILES["full"]
    assert (full.iterations_fast, full.iterations_slh_f128, full.iterations_slh_slow) == (
        500,
        100,
        30,
    )
    assert full.warmup == 10 and full.mldsa_samples == 5000
    assert set(full.exp2_files) == {"100KB", "5MB", "50MB"}
    assert full.exp2_files["50MB"] == 50 * 1024 * 1024
    assert full.exp2_iterations >= 10
    assert full.exp3_inputs == ("contract_demo.pdf", "contract_100KB.pdf")
    assert full.algorithms is None


def test_iterations_for_families():
    from pqc_sign.algorithms import get_algorithm

    full = br.PROFILES["full"]
    assert br.iterations_for(full, get_algorithm("RSA-3072")) == 500
    assert br.iterations_for(full, get_algorithm("Hybrid-ECDSA-P256+ML-DSA-44")) == 500
    assert br.iterations_for(full, get_algorithm("SLH-DSA-SHAKE-128f")) == 100
    assert br.iterations_for(full, get_algorithm("SLH-DSA-SHA2-128s")) == 30
    assert br.iterations_for(full, get_algorithm("SLH-DSA-SHA2-256f")) == 30


def test_exp1_raw_rows(exp1_rows):
    raw, _, _ = exp1_rows
    assert len(raw) == len(ALGS) * 3 * 3  # algorithms x ops x iterations
    assert {r["operation"] for r in raw} == {"keygen", "sign", "verify"}
    assert all(r["time_ms"] > 0 for r in raw)
    assert all(r["run_id"] == "test-run" for r in raw)
    for r in raw:
        assert (r["sig_bytes"] is not None) == (r["operation"] == "sign")
    ml = [r for r in raw if r["algorithm"] == "ML-DSA-44" and r["operation"] == "sign"]
    assert {r["sig_bytes"] for r in ml} == {2420}
    assert all(r["nist_level"] is None for r in raw if r["algorithm"] == "ECDSA-P256")


def test_exp1_summary_consistent(exp1_rows):
    _, summary, _ = exp1_rows
    assert len(summary) == len(ALGS) * 3
    for s in summary:
        assert s["min_ms"] <= s["median_ms"] <= s["max_ms"]
        assert s["min_ms"] <= s["p5_ms"] <= s["p95_ms"] <= s["max_ms"]
        assert s["n"] == 3
        assert s["pk_bytes"] > 0 and s["sk_bytes"] > 0
    slh = next(
        s for s in summary if s["algorithm"] == "SLH-DSA-SHA2-128f" and s["operation"] == "sign"
    )
    assert slh["sig_bytes"] == slh["sig_bytes_min"] == slh["sig_bytes_max"] == 17088
    verify = next(s for s in summary if s["operation"] == "verify")
    assert verify["sig_bytes"] is None


def test_exp1_distribution_only_mldsa(exp1_rows):
    _, _, dist = exp1_rows
    assert {r["algorithm"] for r in dist} == {"ML-DSA-44"}  # only ML-DSA in the tiny list
    assert len(dist) == TINY.mldsa_samples
    assert [r["sample"] for r in dist] == list(range(TINY.mldsa_samples))


def test_sha2_vs_shake_derived_from_summary():
    summary = [
        {"algorithm": a, "operation": op, "n": 3, "mean_ms": 1.0, "median_ms": 1.0, "stdev_ms": 0.1}
        for a in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128s", "ML-DSA-44")
        for op in ("keygen", "sign", "verify")
    ]
    rows = br.exp2_sha2_vs_shake(summary, "r")
    assert {(r["algorithm"], r["hash_family"], r["variant"]) for r in rows} == {
        ("SLH-DSA-SHA2-128f", "SHA2", "f"),
        ("SLH-DSA-SHAKE-128s", "SHAKE", "s"),
    }
    assert len(rows) == 6


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    d = tmp_path_factory.mktemp("bench")
    return {"100KB": make_synthetic_pdf(d / "s100.pdf", 100 * 1024)}


def test_exp2_timing_rows(files):
    rows = br.exp2_timing(TINY, "r", files)
    cells = {(r["algorithm"], r["mode"]) for r in rows}
    assert cells == {
        ("ML-DSA-65", "pure"),
        ("ML-DSA-65", "app-prehash"),
        ("SLH-DSA-SHA2-128f", "pure"),
        ("SLH-DSA-SHA2-128f", "app-prehash"),
        ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa"),
    }
    assert len(rows) == len(cells) * 2 * TINY.exp2_iterations  # x ops x iterations
    for r in rows:
        assert r["t_total_ms"] == pytest.approx(r["t_hash_ms"] + r["t_crypto_ms"])
        assert (r["t_hash_ms"] > 0) == (r["mode"] == "app-prehash")
        assert r["t_read_ms"] > 0 and r["file_bytes"] == files["100KB"].stat().st_size


def test_memory_cell_subprocess(tmp_path):
    big = make_synthetic_pdf(tmp_path / "big.pdf", 20 * 1024 * 1024)
    results = {}
    for mode in ("pure", "app-prehash-stream"):
        out = subprocess.run(
            [
                sys.executable,
                "-m",
                "pqc_sign.benchmark_runner",
                "--memory-cell",
                "ML-DSA-65",
                mode,
                str(big),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        cell = json.loads(out.stdout)
        assert cell["peak_rss_bytes"] >= cell["baseline_rss_bytes"]
        assert cell["delta_rss_bytes"] == cell["peak_rss_bytes"] - cell["baseline_rss_bytes"]
        assert cell["wall_ms"] > 0
        results[mode] = cell["delta_rss_bytes"]
    assert results["app-prehash-stream"] < results["pure"]
    assert results["pure"] >= 20 * 1024 * 1024


def test_exp2_memory_rows(files):
    rows = br.exp2_memory(TINY, "r", files)
    modes = {(r["algorithm"], r["mode"]) for r in rows}
    assert ("ML-DSA-65", "app-prehash-stream") in modes
    assert ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa") in modes
    assert all(r["file_label"] == "100KB" for r in rows)


def test_exp3_rows(tmp_path):
    inputs = {"contract_demo.pdf": make_contract_pdf(tmp_path / "contract_demo.pdf")}
    rows = br.exp3(TINY, "r", inputs)
    assert len(rows) == len(ALGS) * 2
    for r in rows:
        assert r["verify_status"] == "VALID"
        assert r["added_bytes"] == r["signed_bytes"] - r["original_bytes"]
        assert r["bloat_pct"] == pytest.approx(
            100 * r["added_bytes"] / r["original_bytes"], rel=1e-3
        )
    by = {(r["algorithm"], r["encoding"]): r for r in rows}
    slh_b64, slh_bin = by[("SLH-DSA-SHA2-128f", "base64")], by[("SLH-DSA-SHA2-128f", "binary")]
    assert slh_bin["sig_encoded_bytes"] == 17088 < slh_b64["sig_encoded_bytes"]
    assert slh_b64["sig_encoded_bytes"] == 4 * ((17088 + 2) // 3)


def test_timed_loop_reenables_gc_after_exception():
    def boom():
        raise RuntimeError("x")

    with pytest.raises(RuntimeError):
        br.timed(boom, 3)
    assert gc.isenabled()


def test_exp1_keygen_timing_excludes_serialisation(monkeypatch):
    from pqc_sign.crypto_wrapper import UnifiedSigner

    calls = {"keypair": 0, "native": 0}
    orig_kp, orig_native = UnifiedSigner.generate_keypair, UnifiedSigner.generate_native

    def kp(self):
        calls["keypair"] += 1
        return orig_kp(self)

    def native(self):
        calls["native"] += 1
        return orig_native(self)

    monkeypatch.setattr(UnifiedSigner, "generate_keypair", kp)
    monkeypatch.setattr(UnifiedSigner, "generate_native", native)
    one = br.Profile(**{**TINY.__dict__, "algorithms": ("ECDSA-P256",), "warmup": 1})
    br.exp1(one, "r")
    assert calls["native"] == one.iterations_fast  # timed loop
    assert calls["keypair"] == one.warmup + 1  # warm-up + one serialised pair for sizes


def test_parse_vmhwm_from_proc_status():
    status = "Name:\tpython3\nVmPeak:\t  300000 kB\nVmHWM:\t   51234 kB\nVmRSS:\t   40000 kB\n"
    assert br.parse_vmhwm(status) == 51234 * 1024
    assert br.parse_vmhwm("Name:\tpython3\n") is None


def test_memory_baseline_is_not_inherited_from_a_big_parent(tmp_path):
    """A child started from a process with a large peak must still measure its own growth."""
    big = make_synthetic_pdf(tmp_path / "big.pdf", 8 * 1024 * 1024)
    ballast = bytearray(200 * 1024 * 1024)  # raise *this* process's peak RSS first
    ballast[::4096] = b"x" * len(ballast[::4096])
    out = subprocess.run(
        [
            sys.executable,
            "-m",
            "pqc_sign.benchmark_runner",
            "--memory-cell",
            "ML-DSA-65",
            "pure",
            str(big),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    del ballast
    assert json.loads(out.stdout)["delta_rss_bytes"] >= 8 * 1024 * 1024


# --------------------------------------------------- unit tests for helpers and error paths


def test_profile_without_algorithm_list_uses_every_core_algorithm():
    from pqc_sign.algorithms import core_algorithms

    profile = dataclasses.replace(TINY, algorithms=None)
    assert br._algorithms(profile) == list(core_algorithms())
    assert [s.name for s in br._algorithms(TINY)] == list(ALGS)


def test_stats_single_sample_has_zero_spread():
    s = br._stats([4.0])
    assert s["n"] == 1 and s["p5_ms"] == s["p95_ms"] == 4.0 and s["stdev_ms"] == 0.0


def test_stats_percentiles_of_known_series():
    s = br._stats([float(x) for x in range(1, 101)])
    assert s["n"] == 100 and s["median_ms"] == 50.5
    assert s["p5_ms"] < s["median_ms"] < s["p95_ms"]
    assert s["stdev_ms"] == pytest.approx(29.011, abs=0.01)


def test_parse_vmhwm_rejects_unknown_unit():
    with pytest.raises(ValueError, match="unexpected VmHWM unit"):
        br.parse_vmhwm("VmHWM:\t 12 MB\n")


def test_maxrss_prefers_proc_status_on_linux(monkeypatch, tmp_path):
    status = tmp_path / "status"
    status.write_text("VmHWM:\t   2048 kB\n")
    real = br.Path
    monkeypatch.setattr(br, "Path", lambda p: status if str(p) == "/proc/self/status" else real(p))
    monkeypatch.setattr(br.platform, "system", lambda: "Linux")
    assert br._maxrss_bytes() == 2048 * 1024


def test_maxrss_falls_back_to_getrusage_units(monkeypatch, tmp_path):
    real = br.Path
    monkeypatch.setattr(br, "Path", lambda p: tmp_path / "absent" if "proc" in str(p) else real(p))
    rusage = type("R", (), {"ru_maxrss": 1000})()
    monkeypatch.setattr(br.resource, "getrusage", lambda who: rusage)
    monkeypatch.setattr(br.platform, "system", lambda: "Linux")
    assert br._maxrss_bytes() == 1000 * 1024  # Linux: kilobytes
    monkeypatch.setattr(br.platform, "system", lambda: "Darwin")
    assert br._maxrss_bytes() == 1000  # macOS: bytes


def test_maxrss_linux_status_without_vmhwm_falls_back(monkeypatch, tmp_path):
    status = tmp_path / "status"
    status.write_text("Name:\tpython\n")
    real = br.Path
    monkeypatch.setattr(br, "Path", lambda p: status if str(p) == "/proc/self/status" else real(p))
    monkeypatch.setattr(br.platform, "system", lambda: "Linux")
    monkeypatch.setattr(br.resource, "getrusage", lambda who: type("R", (), {"ru_maxrss": 7})())
    assert br._maxrss_bytes() == 7 * 1024


@pytest.mark.parametrize(
    ("alg", "mode"),
    [
        ("ML-DSA-44", "pure"),
        ("ML-DSA-44", "app-prehash"),
        ("ML-DSA-44", "app-prehash-stream"),
        ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa"),
    ],
)
def test_memory_cell_modes_in_process(tmp_path, alg, mode):
    f = make_synthetic_pdf(tmp_path / "f.pdf", 50 * 1024)
    cell = br.memory_cell(alg, mode, f)
    assert set(cell) >= {"baseline_rss_bytes", "peak_rss_bytes", "delta_rss_bytes", "wall_ms"}
    assert cell["delta_rss_bytes"] == cell["peak_rss_bytes"] - cell["baseline_rss_bytes"] >= 0
    assert cell["wall_ms"] > 0


def test_memory_cell_unknown_mode(tmp_path):
    f = make_synthetic_pdf(tmp_path / "f.pdf", 20 * 1024)
    with pytest.raises(ValueError, match="unknown mode 'bogus'"):
        br.memory_cell("ECDSA-P256", "bogus", f)


def test_module_entry_point_prints_memory_cell_json(tmp_path, monkeypatch, capsys):
    f = make_synthetic_pdf(tmp_path / "f.pdf", 20 * 1024)
    monkeypatch.setattr(sys, "argv", ["br", "--memory-cell", "ECDSA-P256", "pure", str(f)])
    with pytest.warns(RuntimeWarning):  # runpy re-executes an already imported module
        runpy.run_module("pqc_sign.benchmark_runner", run_name="__main__")
    assert "peak_rss_bytes" in json.loads(capsys.readouterr().out)


def test_module_entry_point_usage_error(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["br", "oops"])
    with pytest.warns(RuntimeWarning), pytest.raises(SystemExit, match="usage"):
        runpy.run_module("pqc_sign.benchmark_runner", run_name="__main__")


def _verify_always_false(monkeypatch):
    monkeypatch.setattr(br.UnifiedSigner, "verify", lambda self, *a, **k: False)


def test_exp1_fails_loudly_on_invalid_signature(monkeypatch):
    # warm-up verifies are ignored; only the post-timing sanity check may raise
    _verify_always_false(monkeypatch)
    with pytest.raises(RuntimeError, match="ECDSA-P256: produced an invalid signature"):
        br.exp1(dataclasses.replace(TINY, algorithms=("ECDSA-P256",)), "r")


def test_mldsa_distribution_fails_loudly_on_invalid_signature(monkeypatch):
    _verify_always_false(monkeypatch)
    from pqc_sign.algorithms import get_algorithm

    with pytest.raises(RuntimeError, match="ML-DSA-44: produced an invalid signature"):
        br._mldsa_distribution(TINY, "r", get_algorithm("ML-DSA-44"))


def test_exp2_sign_branch_checks_its_own_signature(monkeypatch, files):
    _verify_always_false(monkeypatch)
    with pytest.raises(RuntimeError, match="ML-DSA-65/pure: invalid signature"):
        br.exp2_timing(TINY, "r", files)


def test_exp2_verify_branch_reports_failed_verification(monkeypatch, files):
    monkeypatch.setattr(br, "EXP2_CELLS", (("ML-DSA-65", "pure"),))
    real = br._Exp2Cell.verify
    calls = {"n": 0}

    def counting(self, sig):
        calls["n"] += 1
        return real(self, sig)

    monkeypatch.setattr(br._Exp2Cell, "verify", counting)
    br.exp2_timing(TINY, "r", files)  # dry run: how many verifications does one cell make?
    total = calls["n"]
    calls["n"] = 0

    def fail_last(self, sig):
        calls["n"] += 1
        t_hash, t_crypto, ok = real(self, sig)
        return t_hash, t_crypto, ok and calls["n"] < total

    # the very last verification of a cell belongs to the verify operation
    monkeypatch.setattr(br._Exp2Cell, "verify", fail_last)
    with pytest.raises(RuntimeError, match="ML-DSA-65/pure: verification failed"):
        br.exp2_timing(TINY, "r", files)


def test_exp3_requires_valid_signatures(monkeypatch, tmp_path):
    contract = make_contract_pdf(tmp_path / "c.pdf")
    bad = type("R", (), {"status": br.Status.INVALID_SIGNATURE})()
    monkeypatch.setattr(br, "verify_bytes", lambda *a, **k: bad)
    with pytest.raises(RuntimeError, match="ECDSA-P256/base64: INVALID_SIGNATURE"):
        br.exp3(TINY, "r", {"c": contract})


def test_run_rejects_unknown_experiment(tmp_path):
    with pytest.raises(ValueError, match=r"unknown experiments: \['exp9'\]"):
        br.run(TINY, out_root=tmp_path, data_dir=tmp_path, only={"exp1", "exp9"})
    assert list(tmp_path.iterdir()) == []  # failed before creating a run directory
