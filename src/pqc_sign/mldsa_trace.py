"""Replay ML-DSA signing attempt by attempt (FIPS 204, Alg. 7 "Fiat-Shamir with aborts").

liboqs only returns the final signature. To show *why* a signature costs several loop
iterations, this module re-runs the loop of the pure-Python reference ``dilithium-py`` with the
scheme's own primitives and records, for every attempt, the four values the algorithm tests:

* ``‖z‖∞ < γ1 − β``  (response does not leak ``s1``)
* ``‖r0‖∞ < γ2 − β`` (low bits of ``w − c·s2`` do not leak ``s2``)
* ``‖c·t0‖∞ < γ2``   (the hint correction stays small)
* ``weight(h) ≤ ω``  (the hint fits in the signature)

Unlike the reference loop, which restarts at the first failing check, all four values are
computed on every attempt; ``failed_gate`` is the first failing gate in FIPS order. The result
is byte-identical to ``_sign_internal`` for the same ``rnd`` (pinned by a test). Only the trace
is produced here; timings always come from liboqs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from dilithium_py.ml_dsa.ml_dsa import ML_DSA

from .crypto_wrapper import UnifiedSigner

Gate = Literal["z", "r0", "ct0", "hint"]

_SCHEMES = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
_Q = 8380417  # the ML-DSA modulus (FIPS 204, Table 1)


@dataclass
class Attempt:
    """One pass of the Alg. 7 loop with its four gate values and bounds."""

    index: int
    z_norm: int
    z_bound: int
    r0_norm: int
    r0_bound: int
    ct0_norm: int
    ct0_bound: int
    hint_weight: int
    hint_bound: int
    failed_gate: Gate | None


@dataclass
class Trace:
    """A complete signing run: every attempt, the signature and where its parts sit."""

    algorithm: str
    attempts: list[Attempt]
    signature: bytes
    public_key: bytes
    layout: dict[str, tuple[int, int]]  # byte ranges (start, end) of c_tilde, z and h


def _scheme(algorithm: str) -> ML_DSA:
    try:
        return _SCHEMES[algorithm]
    except KeyError:
        raise ValueError(
            f"{algorithm!r} is not an ML-DSA parameter set (expected one of {sorted(_SCHEMES)})"
        ) from None


def _abs_centered(coefficient: int) -> int:
    """|c| for c reduced into the centred range (-q/2, q/2]; a gate fails when this ≥ bound."""
    reduced = coefficient % _Q
    return abs(reduced - _Q) if reduced > (_Q - 1) // 2 else reduced


def _inf_norm(vector) -> int:
    return max(_abs_centered(c) for row in vector.rows() for poly in row for c in poly.coeffs)


def params(algorithm: str) -> dict[str, int]:
    """The ML-DSA parameters the signing loop tests against (FIPS 204, Table 1)."""
    scheme = _scheme(algorithm)
    return {
        "gamma1": scheme.gamma_1,
        "gamma2": scheme.gamma_2,
        "beta": scheme.beta,
        "omega": scheme.omega,
        "tau": scheme.tau,
        "k": scheme.k,
        "l": scheme.l,
    }


def trace_signing(
    algorithm: str,
    message: bytes,
    rnd: bytes | None = None,
    keys: tuple[bytes, bytes] | None = None,
) -> Trace:
    """Sign ``message`` (empty context) and record every attempt of the Alg. 7 loop.

    ``keys`` is ``(public_key, secret_key)`` in dilithium-py's encoding, which is the raw
    FIPS 204 encoding liboqs uses; a fresh pair is generated when omitted. ``rnd=None`` draws
    32 random bytes (hedged signing, FIPS 204 Alg. 2); pass 32 bytes for a reproducible run.
    """
    scheme = _scheme(algorithm)
    public_key, secret_key = keys if keys is not None else scheme.keygen()
    rnd = os.urandom(32) if rnd is None else rnd
    m_prime = bytes([0, 0]) + message  # M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M with an empty ctx

    rho, k, tr, s1, s2, t0 = scheme._unpack_sk(secret_key)
    s1_hat, s2_hat, t0_hat = s1.to_ntt(), s2.to_ntt(), t0.to_ntt()
    a_hat = scheme._expand_matrix_from_seed(rho)
    mu = scheme._h(tr + m_prime, 64)
    rho_prime = scheme._h(k + rnd + mu, 64)

    z_bound = scheme.gamma_1 - scheme.beta
    r0_bound = scheme.gamma_2 - scheme.beta
    ct0_bound = scheme.gamma_2
    alpha = scheme.gamma_2 << 1

    attempts: list[Attempt] = []
    kappa = 0
    while True:
        y = scheme._expand_mask_vector(rho_prime, kappa)
        w = (a_hat @ y.to_ntt()).from_ntt()
        kappa += scheme.l

        w1 = w.high_bits(alpha)
        c_tilde = scheme._h(mu + w1.bit_pack_w(scheme.gamma_2), scheme.c_tilde_bytes)
        c_hat = scheme.R.sample_in_ball(c_tilde, scheme.tau).to_ntt()

        z = y + s1_hat.scale(c_hat).from_ntt()
        w_minus_cs2 = w - s2_hat.scale(c_hat).from_ntt()
        r0 = w_minus_cs2.low_bits(alpha)
        c_t0 = t0_hat.scale(c_hat).from_ntt()
        h = (-c_t0).make_hint(w_minus_cs2 + c_t0, alpha)

        z_norm, r0_norm, ct0_norm = _inf_norm(z), _inf_norm(r0), _inf_norm(c_t0)
        weight = h.sum_hint()
        passed = {
            "z": z_norm < z_bound,
            "r0": r0_norm < r0_bound,
            "ct0": ct0_norm < ct0_bound,
            "hint": weight <= scheme.omega,
        }
        failed = next((gate for gate in ("z", "r0", "ct0", "hint") if not passed[gate]), None)
        attempts.append(
            Attempt(
                index=len(attempts) + 1,
                z_norm=z_norm,
                z_bound=z_bound,
                r0_norm=r0_norm,
                r0_bound=r0_bound,
                ct0_norm=ct0_norm,
                ct0_bound=ct0_bound,
                hint_weight=weight,
                hint_bound=scheme.omega,
                failed_gate=failed,
            )
        )
        if failed is None:
            break

    signature = scheme._pack_sig(c_tilde, z, h)
    z_end = len(signature) - scheme.k - scheme.omega
    layout = {
        "c_tilde": (0, scheme.c_tilde_bytes),
        "z": (scheme.c_tilde_bytes, z_end),
        "h": (z_end, len(signature)),
    }
    return Trace(algorithm, attempts, signature, public_key, layout)


def hedged_pair(algorithm: str, message: bytes) -> tuple[bytes, bytes]:
    """Two liboqs signatures of ``message`` under one key; liboqs signs hedged, so they differ."""
    _scheme(algorithm)
    with UnifiedSigner(algorithm) as signer:
        signer.generate_keypair()
        return signer.sign(message), signer.sign(message)
