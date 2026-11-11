"""Count ML-DSA rejection-sampling iterations per signature (experiment 1C).

ML-DSA signing ("Fiat-Shamir with aborts", FIPS 204 Alg. 7) repeats its main loop until a
candidate signature leaks nothing about the secret key. The number of repetitions is random,
with an expected value of 4.25 / 5.1 / 3.85 for ML-DSA-44 / 65 / 87 (FIPS 204, Table 1).

liboqs does not expose that count, so it is measured with the pure-Python reference
implementation ``dilithium-py``: every loop iteration expands exactly one mask vector, so
counting calls to ``_expand_mask_vector`` counts iterations. Only the count is used — timings
always come from liboqs.
"""

from __future__ import annotations

import os

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

EXPECTED_ITERATIONS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}
_SCHEMES = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}


def signing_iterations(algorithm: str, samples: int) -> list[int]:
    """Sign ``samples`` random 32-byte messages and return the loop count of each signature."""
    scheme = _SCHEMES[algorithm]
    public_key, secret_key = scheme.keygen()
    original = scheme._expand_mask_vector  # bound method of the shared instance
    calls = 0

    def counting(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    counts = []
    scheme._expand_mask_vector = counting
    try:
        for _ in range(samples):
            calls = 0
            message = os.urandom(32)
            signature = scheme.sign(secret_key, message)
            if not scheme.verify(public_key, message, signature):
                raise RuntimeError(
                    f"{algorithm}: reference implementation produced a bad signature"
                )
            counts.append(calls)
    finally:
        del scheme._expand_mask_vector  # restore the class method
    return counts
