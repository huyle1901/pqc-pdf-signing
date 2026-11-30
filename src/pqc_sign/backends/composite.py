"""RFC 10073 composite signature ``id-MLDSA65-ECDSA-P256-SHA512`` (OID 1.3.6.1.5.5.7.6.45).

Both components sign the same message representative

    M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)

with ``Prefix = "CompositeAlgorithmSignatures2025"`` and
``Label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"``. ML-DSA-65 signs M' with the ML-DSA context
string set to the Label; ECDSA P-256 signs M' with SHA-256 (ecdsa-with-SHA256). Encodings
follow the RFC: the public key is ``ML-DSA pk (1952 B) || uncompressed P-256 point (65 B)`` and
the signature is ``ML-DSA sig (3309 B) || ECDSA DER signature``.

Conformance is shown by verifying the RFC Appendix E test vector (``tests/vectors``). The RFC
secret key cannot be loaded because liboqs exposes no seeded ML-DSA key generation, so signing
is covered by round-trip tests. The secret key of this backend is an internal format,
``pack_parts(ml_dsa_sk, ecdsa_pkcs8)``, and is not the RFC seed encoding.

The application context string (RFC 10073 ``ctx``, at most 255 bytes) is fixed at construction,
like the ML-DSA context of ``OqsBackend``. ``UnifiedSigner.verify`` is the one boundary that
maps library exceptions to ``False``.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pqc_sign.algorithms import AlgorithmSpec, get_algorithm
from pqc_sign.backends.base import pack_parts, packed_length, unpack_parts
from pqc_sign.backends.classical import ClassicalBackend
from pqc_sign.backends.oqs import OqsBackend

NAME = "Composite-ML-DSA-65-ECDSA-P256"
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"

_POINT_LEN = 65  # 0x04 || X || Y


def message_representative(message: bytes, ctx: bytes = b"") -> bytes:
    """Return M' (RFC 10073 section 4); ``ctx`` is limited to 255 bytes."""
    if len(ctx) > 255:
        raise ValueError("composite context string is longer than 255 bytes")
    return PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(message).digest()


def _point_to_spki(point: bytes) -> bytes:
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _spki_to_point(spki: bytes) -> bytes:
    key = serialization.load_der_public_key(spki)
    return key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


class CompositeBackend:
    """ML-DSA-65 (liboqs, context = Label) + ECDSA P-256 (``cryptography``) behind one key."""

    def __init__(self, spec: AlgorithmSpec, ctx: bytes = b""):
        if len(ctx) > 255:
            raise ValueError("composite context string is longer than 255 bytes")
        self.spec = spec
        self._ctx = ctx
        self._ml = OqsBackend(get_algorithm("ML-DSA-65"), context=LABEL)
        self._ml_pk_len, _, self._ml_sig_len = self._ml.nominal_sizes()
        self._ec = ClassicalBackend(get_algorithm("ECDSA-P256"))
        self._spki_cache: tuple[bytes, bytes] | None = None

    def _ec_spki(self, point: bytes) -> bytes:
        """DER form of the EC public key, converted once per key (verify excludes parsing)."""
        if self._spki_cache is None or self._spki_cache[0] != point:
            self._spki_cache = (point, _point_to_spki(point))
        return self._spki_cache[1]

    def generate_native(self) -> None:
        self._ml.generate_native()
        self._ec.generate_native()

    def generate(self) -> tuple[bytes, bytes]:
        ml_pk, ml_sk = self._ml.generate()
        ec_spki, ec_sk = self._ec.generate()
        return ml_pk + _spki_to_point(ec_spki), pack_parts(ml_sk, ec_sk)

    def load(self, public_key: bytes, secret_key: bytes) -> None:
        ml_sk, ec_sk = unpack_parts(secret_key, 2)
        self._ml.load(public_key[: self._ml_pk_len], ml_sk)
        self._ec.load(b"", ec_sk)

    def _sign_representative(self, representative: bytes) -> bytes:
        return self._ml.sign(representative) + self._ec.sign(representative)

    def sign(self, message: bytes) -> bytes:
        return self._sign_representative(message_representative(message, self._ctx))

    def well_formed(self, signature: bytes, public_key: bytes) -> bool:
        ml_pk = public_key[: self._ml_pk_len]
        point = public_key[self._ml_pk_len :]
        if len(point) != _POINT_LEN or point[0] != 0x04:
            return False
        ml_sig, ec_sig = signature[: self._ml_sig_len], signature[self._ml_sig_len :]
        return self._ml.well_formed(ml_sig, ml_pk) and self._ec.well_formed(ec_sig, point)

    def verify_unchecked(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        m = message_representative(message, self._ctx)
        ml_ok = self._ml.verify_unchecked(
            m, signature[: self._ml_sig_len], public_key[: self._ml_pk_len]
        )
        ec_ok = self._ec.verify_unchecked(
            m, signature[self._ml_sig_len :], self._ec_spki(public_key[self._ml_pk_len :])
        )
        return ml_ok and ec_ok

    def close(self) -> None:
        self._ml.close()
        self._ec.close()

    def nominal_sizes(self) -> tuple[int, int, int] | None:
        ml_pk, ml_sk, ml_sig = self._ml.nominal_sizes()
        _, ec_sk, ec_sig = self._ec.nominal_sizes()
        return ml_pk + _POINT_LEN, packed_length(ml_sk, ec_sk), ml_sig + ec_sig
