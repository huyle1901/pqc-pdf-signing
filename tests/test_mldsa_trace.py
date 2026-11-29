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


@pytest.fixture(scope="module")
def keys():
    return {name: scheme.keygen() for name, scheme in SCHEMES.items()}


@pytest.fixture(scope="module")
def traces(keys):
    out = {}
    for name in SCHEMES:
        out[name] = [
            mt.trace_signing(name, MESSAGE, rnd=bytes([i]) * 32, keys=keys[name]) for i in range(3)
        ]
    return out


@pytest.mark.parametrize("name", list(SCHEMES))
def test_trace_matches_reference_signature(name, keys):
    pk, sk = keys[name]
    rnd = bytes(range(32))
    trace = mt.trace_signing(name, MESSAGE, rnd=rnd, keys=keys[name])
    assert trace.signature == SCHEMES[name]._sign_internal(sk, b"\x00\x00" + MESSAGE, rnd)
    assert trace.public_key == pk
    assert trace.algorithm == name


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


def test_gates_are_all_computed_even_after_an_early_failure(traces):
    # With ML-DSA-65 a rejected attempt usually fails several gates at once; the point is that
    # no value is left at a placeholder, whatever failed first.
    rejected = [a for t in traces["ML-DSA-65"] for a in t.attempts if a.failed_gate]
    assert rejected
    assert all(a.ct0_norm > 0 and a.r0_norm > 0 and a.z_norm > 0 for a in rejected)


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
