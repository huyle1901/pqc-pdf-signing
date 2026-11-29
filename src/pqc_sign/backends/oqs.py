"""ML-DSA, SLH-DSA and HashSLH-DSA via liboqs (raw key and signature bytes)."""

from __future__ import annotations

from pqc_sign.algorithms import AlgorithmSpec
from pqc_sign.oqs_loader import load_oqs


class OqsBackend:
    """liboqs signatures; ``context`` is an optional fixed FIPS 204/205 context string."""

    def __init__(self, spec: AlgorithmSpec, context: bytes = b""):
        self.spec = spec
        self._context = context
        self._oqs = load_oqs()
        self._sig = self._oqs.Signature(spec.backend_id)
        d = self._sig.details
        self._lengths = (d["length_public_key"], d["length_secret_key"], d["length_signature"])
        self._has_key = False

    def generate_native(self) -> None:
        self._sig.generate_keypair()
        self._has_key = True

    def generate(self) -> tuple[bytes, bytes]:
        pk = self._sig.generate_keypair()
        self._has_key = True
        return bytes(pk), bytes(self._sig.export_secret_key())

    def load(self, public_key: bytes, secret_key: bytes) -> None:
        self._sig.free()
        self._sig = self._oqs.Signature(self.spec.backend_id, secret_key)
        self._has_key = True

    def sign(self, message: bytes) -> bytes:
        if not self._has_key:
            raise RuntimeError("no secret key loaded")
        if self._context:
            return bytes(self._sig.sign_with_ctx_str(message, self._context))
        return bytes(self._sig.sign(message))

    def well_formed(self, signature: bytes, public_key: bytes) -> bool:
        """Exact lengths only: liboqs 0.16.0 reads out of bounds on short SLH-DSA signatures."""
        pk_len, _, sig_len = self._lengths
        return len(public_key) == pk_len and len(signature) == sig_len

    def verify_unchecked(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        if self._context:
            return bool(
                self._sig.verify_with_ctx_str(message, signature, self._context, public_key)
            )
        return bool(self._sig.verify(message, signature, public_key))

    def close(self) -> None:
        self._sig.free()

    def nominal_sizes(self) -> tuple[int, int, int] | None:
        return self._lengths
