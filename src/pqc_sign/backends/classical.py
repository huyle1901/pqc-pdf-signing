"""RSA-PSS and ECDSA via ``cryptography``. Keys: DER SubjectPublicKeyInfo / PKCS#8."""

from __future__ import annotations

from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from pqc_sign.algorithms import AlgorithmSpec

# DER ECDSA-Sig-Value = SEQUENCE { r INTEGER, s INTEGER } for an n-byte group order: at most
# 2 (SEQUENCE header) + 2 * (2 (INTEGER header) + n + 1 (sign padding)) = 2 * (n + 3) + 2 bytes,
# i.e. 72 for P-256 and 104 for P-384. The length varies from signature to signature, hence an
# upper bound rather than an exact length.
_ECDSA_MAX_SIG = {"p256": 72, "p384": 104}


class ClassicalBackend:
    """Classical backend; ``well_formed`` ignores the public key (DER is parsed on verify)."""

    def __init__(self, spec: AlgorithmSpec):
        self.spec = spec
        kind, param = spec.backend_id.split("-")[:2]
        self._kind = kind
        if kind == "rsa":
            self._bits = int(param)
            self._hash = hashes.SHA256()
            self._padding = padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
            )
        else:
            self._curve = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[param]
            self._max_sig = _ECDSA_MAX_SIG[param]
            self._hash = hashes.SHA256() if param == "p256" else hashes.SHA384()
        self._sk: Any = None
        self._pk_cache: tuple[bytes, Any] | None = None

    def generate_native(self) -> None:
        if self._kind == "rsa":
            self._sk = rsa.generate_private_key(public_exponent=65537, key_size=self._bits)
        else:
            self._sk = ec.generate_private_key(self._curve)

    def generate(self) -> tuple[bytes, bytes]:
        self.generate_native()
        return self._encode_pk(self._sk.public_key()), self._encode_sk(self._sk)

    @staticmethod
    def _encode_pk(pk: Any) -> bytes:
        return pk.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @staticmethod
    def _encode_sk(sk: Any) -> bytes:
        return sk.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def load(self, public_key: bytes, secret_key: bytes) -> None:
        try:
            sk = serialization.load_der_private_key(secret_key, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise ValueError(f"not a valid {self.spec.name} secret key: {e}") from e
        if self._kind == "rsa":
            ok = isinstance(sk, rsa.RSAPrivateKey) and sk.key_size == self._bits
        else:
            ok = isinstance(sk, ec.EllipticCurvePrivateKey) and sk.curve.name == self._curve.name
        if not ok:
            raise ValueError(f"secret key type does not match {self.spec.name}")
        self._sk = sk

    def sign(self, message: bytes) -> bytes:
        if self._sk is None:
            raise RuntimeError("no secret key loaded")
        if self._kind == "rsa":
            return self._sk.sign(message, self._padding, self._hash)
        return self._sk.sign(message, ec.ECDSA(self._hash))

    def well_formed(self, signature: bytes, public_key: bytes) -> bool:
        # Signature shape only: the DER public key is parsed (and type-checked) by
        # ``cryptography`` in verify_unchecked, not here.
        if self._kind == "rsa":
            return len(signature) == self._bits // 8
        return 0 < len(signature) <= self._max_sig

    def _public(self, public_key: bytes) -> Any:
        if self._pk_cache is None or self._pk_cache[0] != public_key:
            obj = serialization.load_der_public_key(public_key)
            expected = rsa.RSAPublicKey if self._kind == "rsa" else ec.EllipticCurvePublicKey
            if not isinstance(obj, expected):
                raise ValueError("public key type mismatch")
            if self._kind == "rsa" and obj.key_size != self._bits:
                raise ValueError("RSA key size mismatch")
            if self._kind == "ecdsa" and obj.curve.name != self._curve.name:
                raise ValueError("curve mismatch")
            self._pk_cache = (public_key, obj)
        return self._pk_cache[1]

    def verify_unchecked(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        pk = self._public(public_key)
        if self._kind == "rsa":
            pk.verify(signature, message, self._padding, self._hash)
        else:
            pk.verify(signature, message, ec.ECDSA(self._hash))
        return True

    def close(self) -> None:
        self._sk = None

    def nominal_sizes(self) -> tuple[int, int, int] | None:
        """RSA: ``None`` (DER sizes are exact, measured from a probe key). ECDSA: DER key sizes
        and the DER signature upper bound, so the reported size never depends on one signature."""
        if self._kind == "rsa":
            return None
        key = ec.generate_private_key(self._curve)
        return len(self._encode_pk(key.public_key())), len(self._encode_sk(key)), self._max_sig
