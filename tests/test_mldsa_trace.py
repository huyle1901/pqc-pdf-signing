"""ML-DSA signing trace: the replayed Alg. 7 must be the real run, byte for byte."""

import pytest
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from dilithium_py.utilities.utils import check_norm_bound

from pqc_sign import mldsa_trace as mt
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.oqs_loader import load_oqs

SCHEMES = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
SIG_SIZES = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
MESSAGE = b"inside the algorithm"
Q = 8380417


KEY_SEED = bytes([7]) * 32

# (algorithm, rnd byte, expected attempts); verified once, deterministic because the keys are
# derived from a fixed seed. The first three exercise the rejection loop, the last three do not.
CASES = [
    ("ML-DSA-44", 0, 2),
    ("ML-DSA-65", 0, 6),
    ("ML-DSA-87", 1, 8),
    ("ML-DSA-44", 1, 1),
    ("ML-DSA-65", 5, 1),
    ("ML-DSA-87", 3, 1),
]
CASE_IDS = [f"{name}-rnd{byte}" for name, byte, _ in CASES]


@pytest.fixture(scope="module")
def keys():
    return {name: scheme.key_derive(KEY_SEED) for name, scheme in SCHEMES.items()}


@pytest.fixture(scope="module")
def case_traces(keys):
    return {
        (name, byte): mt.trace_signing(name, MESSAGE, rnd=bytes([byte]) * 32, keys=keys[name])
        for name, byte, _ in CASES
    }


@pytest.fixture(scope="module")
def traces(case_traces):
    out: dict[str, list] = {name: [] for name in SCHEMES}
    for (name, _), trace in case_traces.items():
        out[name].append(trace)
    return out


def _reference_failures(name, sk, rnd):
    """Which gates fail on each attempt, from dilithium-py's own norm checks (no early exit)."""
    scheme = SCHEMES[name]
    rho, k, tr, s1, s2, t0 = scheme._unpack_sk(sk)
    a_hat = scheme._expand_matrix_from_seed(rho)
    mu = scheme._h(tr + b"\x00\x00" + MESSAGE, 64)
    rho_prime = scheme._h(k + rnd + mu, 64)
    alpha = scheme.gamma_2 << 1
    out = []
    for attempt in range(200):
        y = scheme._expand_mask_vector(rho_prime, attempt * scheme.l)
        w = (a_hat @ y.to_ntt()).from_ntt()
        c_tilde = scheme._h(
            mu + w.high_bits(alpha).bit_pack_w(scheme.gamma_2), scheme.c_tilde_bytes
        )
        c_hat = scheme.R.sample_in_ball(c_tilde, scheme.tau).to_ntt()
        z = y + s1.to_ntt().scale(c_hat).from_ntt()
        w_cs2 = w - s2.to_ntt().scale(c_hat).from_ntt()
        c_t0 = t0.to_ntt().scale(c_hat).from_ntt()
        h = (-c_t0).make_hint(w_cs2 + c_t0, alpha)
        failed = {
            "z": z.check_norm_bound(scheme.gamma_1 - scheme.beta),
            "r0": w_cs2.low_bits(alpha).check_norm_bound(scheme.gamma_2 - scheme.beta),
            "ct0": c_t0.check_norm_bound(scheme.gamma_2),
            "hint": h.sum_hint() > scheme.omega,
        }
        out.append({gate for gate, bad in failed.items() if bad})
        if not out[-1]:
            return out
    raise AssertionError("no accepted attempt")


@pytest.mark.parametrize(("name", "byte", "attempts"), CASES, ids=CASE_IDS)
def test_fixed_cases_are_deterministic(name, byte, attempts, case_traces):
    assert len(case_traces[(name, byte)].attempts) == attempts


@pytest.mark.parametrize(("name", "byte", "attempts"), CASES, ids=CASE_IDS)
def test_gate_values_match_independent_recomputation(name, byte, attempts, keys, case_traces):
    expected = _reference_failures(name, keys[name][1], bytes([byte]) * 32)
    trace = case_traces[(name, byte)]
    assert len(expected) == attempts == len(trace.attempts)
    for attempt, reference in zip(trace.attempts, expected, strict=True):
        shown = {
            gate
            for gate, bad in (
                ("z", attempt.z_norm >= attempt.z_bound),
                ("r0", attempt.r0_norm >= attempt.r0_bound),
                ("ct0", attempt.ct0_norm >= attempt.ct0_bound),
                ("hint", attempt.hint_weight > attempt.hint_bound),
            )
            if bad
        }
        assert shown == reference


@pytest.mark.parametrize(("name", "byte", "attempts"), CASES, ids=CASE_IDS)
def test_trace_matches_reference_signature(name, byte, attempts, keys, case_traces):
    pk, sk = keys[name]
    rnd = bytes([byte]) * 32
    trace = case_traces[(name, byte)]
    assert trace.signature == SCHEMES[name]._sign_internal(sk, b"\x00\x00" + MESSAGE, rnd)
    assert trace.public_key == pk
    assert trace.algorithm == name
    assert len(trace.attempts) == attempts


@pytest.mark.parametrize("name", list(SCHEMES))
def test_traced_signature_verifies_with_liboqs(name, traces):
    oqs = load_oqs()
    with oqs.Signature(name) as verifier:
        for trace in traces[name]:
            assert verifier.verify(MESSAGE, trace.signature, trace.public_key)


@pytest.mark.parametrize("name", list(SCHEMES))
def test_attempt_gates_consistent(name, traces):
    scheme = SCHEMES[name]
    bounds = {
        "z": scheme.gamma_1 - scheme.beta,
        "r0": scheme.gamma_2 - scheme.beta,
        "ct0": scheme.gamma_2,
    }
    for trace in traces[name]:
        attempts = trace.attempts
        assert [a.index for a in attempts] == list(range(1, len(attempts) + 1))
        assert attempts[-1].failed_gate is None
        assert all(a.failed_gate is not None for a in attempts[:-1])
        for a in attempts:
            assert (a.z_bound, a.r0_bound, a.ct0_bound) == (
                bounds["z"],
                bounds["r0"],
                bounds["ct0"],
            )
            assert a.hint_bound == scheme.omega
            ok = {
                "z": a.z_norm < a.z_bound,
                "r0": a.r0_norm < a.r0_bound,
                "ct0": a.ct0_norm < a.ct0_bound,
                "hint": a.hint_weight <= a.hint_bound,
            }
            first_failure = next((g for g in ("z", "r0", "ct0", "hint") if not ok[g]), None)
            assert a.failed_gate == first_failure


def test_later_gates_are_computed_after_an_earlier_failure(case_traces):
    # ML-DSA-44, first attempt: z fails first, yet r0 also exceeds its bound while ct0 and the
    # hint pass, so the later values are real measurements and not placeholders.
    first = case_traces[("ML-DSA-44", 0)].attempts[0]
    assert first.failed_gate == "z"
    assert first.z_norm >= first.z_bound
    assert first.r0_norm >= first.r0_bound
    assert 0 < first.ct0_norm < first.ct0_bound
    assert first.hint_weight <= first.hint_bound


def test_known_bounds_and_outcome(case_traces):
    # ML-DSA-44: γ1 = 2^17, γ2 = (q-1)/88, β = 78, ω = 80 (FIPS 204, Table 1).
    attempts = case_traces[("ML-DSA-44", 0)].attempts
    assert [a.failed_gate for a in attempts] == ["z", None]
    assert (attempts[0].z_bound, attempts[0].r0_bound) == (131072 - 78, 95232 - 78)
    assert (attempts[0].ct0_bound, attempts[0].hint_bound) == (95232, 80)


def test_norm_matches_reference_check():
    values = [0, 1, -1, 5, -5, Q // 2, -(Q // 2), Q // 2 + 1, Q - 1, Q, 2 * Q + 7, -Q - 3]
    for bound in (1, 2, 5, 6, Q // 2, Q // 2 + 1):
        for v in values:
            assert (mt._abs_centered(v) >= bound) == check_norm_bound(v, bound, Q)


@pytest.mark.parametrize("name", list(SCHEMES))
def test_layout_covers_signature(name, traces):
    scheme = SCHEMES[name]
    trace = traces[name][0]
    assert len(trace.signature) == SIG_SIZES[name]
    c, z, h = (trace.layout[k] for k in ("c_tilde", "z", "h"))
    assert c == (0, scheme.c_tilde_bytes)
    assert z[0] == c[1] and h[0] == z[1]
    assert h == (len(trace.signature) - scheme.k - scheme.omega, len(trace.signature))


def test_default_rnd_is_hedged_and_keys_generated():
    first = mt.trace_signing("ML-DSA-44", MESSAGE)
    second = mt.trace_signing("ML-DSA-44", MESSAGE)
    assert first.signature != second.signature
    assert first.public_key != second.public_key


@pytest.mark.parametrize("name", ["ML-DSA-44", "ML-DSA-87"])
def test_hedged_pair_differs_and_both_verify(name, monkeypatch):
    captured = {}
    real = UnifiedSigner.generate_keypair

    def spy(self):
        captured["kp"] = real(self)
        return captured["kp"]

    monkeypatch.setattr(UnifiedSigner, "generate_keypair", spy)
    one, two = mt.hedged_pair(name, MESSAGE)
    assert one != two and len(one) == len(two) == SIG_SIZES[name]
    with UnifiedSigner(name) as verifier:
        for sig in (one, two):
            assert verifier.verify(MESSAGE, sig, captured["kp"].public_key)


def test_unknown_algorithm_raises_value_error():
    with pytest.raises(ValueError, match="ML-DSA"):
        mt.trace_signing("RSA-2048", MESSAGE)
    with pytest.raises(ValueError, match="ML-DSA"):
        mt.hedged_pair("SLH-DSA-SHA2-128f", MESSAGE)


def test_params_public_helper():
    from pqc_sign.mldsa_trace import params

    assert params("ML-DSA-65") == {
        "gamma1": 1 << 19,
        "gamma2": 261888,
        "beta": 196,
        "omega": 55,
        "tau": 49,
        "k": 6,
        "l": 5,
    }
    with pytest.raises(ValueError, match="ML-DSA"):
        params("SLH-DSA-SHA2-128f")
