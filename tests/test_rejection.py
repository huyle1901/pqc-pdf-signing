import statistics

import pytest

from pqc_sign import benchmark_runner as br
from pqc_sign.csv_schema import SCHEMAS
from pqc_sign.rejection import EXPECTED_ITERATIONS, signing_iterations


def test_expected_iterations_from_fips204_table1():
    assert EXPECTED_ITERATIONS == {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}


def test_iterations_are_positive_and_counted_per_signature():
    counts = signing_iterations("ML-DSA-65", 25)
    assert len(counts) == 25 and all(isinstance(c, int) and c >= 1 for c in counts)


def test_mean_matches_theory_for_mldsa44():
    counts = signing_iterations("ML-DSA-44", 200)
    # geometric distribution, E = 4.25, sd ≈ 3.7 → standard error ≈ 0.26 for n = 200
    assert abs(statistics.fmean(counts) - 4.25) < 1.1


def test_counter_is_removed_afterwards():
    from dilithium_py.ml_dsa import ML_DSA_44

    signing_iterations("ML-DSA-44", 2)
    assert "_expand_mask_vector" not in vars(ML_DSA_44)


def test_unknown_algorithm():
    with pytest.raises(KeyError):
        signing_iterations("SLH-DSA-SHA2-128f", 1)


def test_exp1c_rows_and_schema():
    assert SCHEMAS["exp1_mldsa_rejections.csv"] == (
        "run_id", "algorithm", "sample", "iterations", "expected_iterations",
    )  # fmt: skip
    profile = br.Profile(**{**br.PROFILES["quick"].__dict__, "rejection_samples": 4})
    rows = br.exp1c(profile, "r")
    assert len(rows) == 12
    assert {r["algorithm"] for r in rows} == set(EXPECTED_ITERATIONS)
    assert all(r["expected_iterations"] == EXPECTED_ITERATIONS[r["algorithm"]] for r in rows)


def test_profiles_define_rejection_samples():
    assert br.PROFILES["full"].rejection_samples == 2000
    assert 0 < br.PROFILES["quick"].rejection_samples <= 100


def test_bad_reference_signature_is_an_error_not_a_count(monkeypatch):
    from dilithium_py.ml_dsa import ML_DSA_44

    monkeypatch.setattr(ML_DSA_44, "verify", lambda *a, **k: False)
    with pytest.raises(RuntimeError, match="bad signature"):
        signing_iterations("ML-DSA-44", 1)
    assert "_expand_mask_vector" not in vars(ML_DSA_44)  # counter removed on the error path too
