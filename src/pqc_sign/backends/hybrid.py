"""Simplified composite ``Hybrid-ECDSA-P256+ML-DSA-44``.

Both components sign the same domain-separated message (``HYBRID_LABEL`` + message); the
signature is valid iff both verify. This mirrors the idea of IETF LAMPS composite signatures
(RFC 10073) but does not claim conformance with it. Keys and signatures are
``pack_parts(ml_dsa_part, ecdsa_part)``.
"""

from __future__ import annotations

from pqc_sign.algorithms import AlgorithmSpec, get_algorithm
from pqc_sign.backends.base import pack_parts, packed_length, unpack_parts
from pqc_sign.backends.classical import ClassicalBackend
from pqc_sign.backends.oqs import OqsBackend

HYBRID_NAME = "Hybrid-ECDSA-P256+ML-DSA-44"
HYBRID_LABEL = b"PQC-HYBRID-v1|" + HYBRID_NAME.encode() + b"|"


class HybridBackend:
    def __init__(self, spec: AlgorithmSpec):
        self.spec = spec
        self._ml = OqsBackend(get_algorithm("ML-DSA-44"))
        self._ec = ClassicalBackend(get_algorithm("ECDSA-P256"))

    def generate_native(self) -> None:
        self._ml.generate_native()
        self._ec.generate_native()

    def generate(self) -> tuple[bytes, bytes]:
        ml_pk, ml_sk = self._ml.generate()
        ec_pk, ec_sk = self._ec.generate()
        return pack_parts(ml_pk, ec_pk), pack_parts(ml_sk, ec_sk)

    def load(self, public_key: bytes, secret_key: bytes) -> None:
        ml_pk, ec_pk = unpack_parts(public_key, 2)
        ml_sk, ec_sk = unpack_parts(secret_key, 2)
        self._ml.load(ml_pk, ml_sk)
        self._ec.load(ec_pk, ec_sk)

    def sign(self, message: bytes) -> bytes:
        m = HYBRID_LABEL + message
        return pack_parts(self._ml.sign(m), self._ec.sign(m))

    def well_formed(self, signature: bytes, public_key: bytes) -> bool:
        # Framing errors raise ValueError; UnifiedSigner.verify maps them to False.
        ml_pk, ec_pk = unpack_parts(public_key, 2)
        ml_sig, ec_sig = unpack_parts(signature, 2)
        return self._ml.well_formed(ml_sig, ml_pk) and self._ec.well_formed(ec_sig, ec_pk)

    def verify_unchecked(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        # Only called after well_formed accepted the framing.
        ml_pk, ec_pk = unpack_parts(public_key, 2)
        ml_sig, ec_sig = unpack_parts(signature, 2)
        m = HYBRID_LABEL + message
        ml_ok = self._ml.verify_unchecked(m, ml_sig, ml_pk)
        ec_ok = self._ec.verify_unchecked(m, ec_sig, ec_pk)
        return ml_ok and ec_ok

    def close(self) -> None:
        self._ml.close()
        self._ec.close()

    def nominal_sizes(self) -> tuple[int, int, int] | None:
        ml, ec = self._ml.nominal_sizes(), self._ec.nominal_sizes()
        return packed_length(ml[0], ec[0]), packed_length(ml[1], ec[1]), packed_length(ml[2], ec[2])
