"""UnifiedSigner: one signing interface over classical, post-quantum and hybrid schemes.

- Classical (``cryptography``): RSA-PSS (MGF1-SHA256, salt = digest length) and ECDSA
  P-256/SHA-256, P-384/SHA-384. Keys: DER SubjectPublicKeyInfo / PKCS#8 DER.
- Post-quantum (liboqs 0.16.0): ML-DSA (FIPS 204), SLH-DSA and HashSLH-DSA (FIPS 205).
  Keys: raw liboqs bytes.
- Hybrid ``Hybrid-ECDSA-P256+ML-DSA-44``: simplified composite — both components sign the
  same domain-separated message; the signature is valid iff both are valid. This mirrors the
  idea of IETF LAMPS composite signatures (RFC 10073) but does not claim conformance with it.

A signer keeps its secret key *loaded* so that ``sign()`` measures signing only, and caches
the parsed public key in ``verify()`` so that verification excludes key parsing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from pqc_sign.algorithms import AlgorithmSpec, get_algorithm
from pqc_sign.oqs_loader import load_oqs

HYBRID_NAME = "Hybrid-ECDSA-P256+ML-DSA-44"
HYBRID_LABEL = b"PQC-HYBRID-v1|" + HYBRID_NAME.encode() + b"|"
PUBLIC_KEY_FORMAT = "pqc-pdf-public-key-v1"
SECRET_KEY_FORMAT = "pqc-pdf-secret-key-v1"


@dataclass(frozen=True)
class KeyPair:
    algorithm: str
    public_key: bytes
    secret_key: bytes


# --------------------------------------------------------------------------- helpers


def pack_parts(*parts: bytes) -> bytes:
    """Concatenate parts, each prefixed with its u32 big-endian length."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def unpack_parts(data: bytes, count: int) -> tuple[bytes, ...]:
    """Inverse of :func:`pack_parts`; raises ``ValueError`` on any malformation."""
    parts, offset = [], 0
    for _ in range(count):
        if offset + 4 > len(data):
            raise ValueError("truncated length prefix")
        (length,) = struct.unpack_from(">I", data, offset)
        offset += 4
        if offset + length > len(data):
            raise ValueError("truncated part")
        parts.append(data[offset : offset + length])
        offset += length
    if offset != len(data):
        raise ValueError("trailing bytes")
    return tuple(parts)


# --------------------------------------------------------------------------- backends


class _ClassicalBackend:
    def __init__(self, spec: AlgorithmSpec):
        self.spec = spec
        kind, param, digest = spec.backend_id.split("-")[0], spec.backend_id.split("-")[1], None
        self._kind = kind
        if kind == "rsa":
            self._bits = int(param)
            digest = hashes.SHA256()
            self._padding = padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH
            )
        else:
            self._curve = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}[param]
            digest = hashes.SHA256() if param == "p256" else hashes.SHA384()
        self._hash = digest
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

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            pk = self._public(public_key)
            if self._kind == "rsa":
                pk.verify(signature, message, self._padding, self._hash)
            else:
                pk.verify(signature, message, ec.ECDSA(self._hash))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def close(self) -> None:
        self._sk = None


class _OqsBackend:
    def __init__(self, spec: AlgorithmSpec):
        self.spec = spec
        self._oqs = load_oqs()
        self._sig = self._oqs.Signature(spec.backend_id)
        d = self._sig.details
        self.lengths = (d["length_public_key"], d["length_secret_key"], d["length_signature"])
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
        return bytes(self._sig.sign(message))

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        pk_len, _, sig_len = self.lengths
        if len(public_key) != pk_len or not 0 < len(signature) <= sig_len:
            return False
        try:
            return bool(self._sig.verify(message, signature, public_key))
        except (ValueError, RuntimeError):
            return False

    def close(self) -> None:
        self._sig.free()


class _HybridBackend:
    def __init__(self, spec: AlgorithmSpec):
        self.spec = spec
        self._ml = _OqsBackend(get_algorithm("ML-DSA-44"))
        self._ec = _ClassicalBackend(get_algorithm("ECDSA-P256"))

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

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            ml_pk, ec_pk = unpack_parts(public_key, 2)
            ml_sig, ec_sig = unpack_parts(signature, 2)
        except ValueError:
            return False
        m = HYBRID_LABEL + message
        ml_ok = self._ml.verify(m, ml_sig, ml_pk)
        ec_ok = self._ec.verify(m, ec_sig, ec_pk)
        return ml_ok and ec_ok

    def close(self) -> None:
        self._ml.close()
        self._ec.close()


# --------------------------------------------------------------------------- facade


class UnifiedSigner:
    """Uniform keygen/sign/verify for every algorithm in :mod:`pqc_sign.algorithms`."""

    def __init__(self, name: str):
        self.spec = get_algorithm(name)
        if self.spec.family == "classical":
            self._backend: Any = _ClassicalBackend(self.spec)
        elif self.spec.family == "hybrid":
            self._backend = _HybridBackend(self.spec)
        else:
            self._backend = _OqsBackend(self.spec)
        self._keypair: KeyPair | None = None

    @property
    def name(self) -> str:
        return self.spec.name

    def generate_keypair(self) -> KeyPair:
        pk, sk = self._backend.generate()
        self._keypair = KeyPair(self.spec.name, pk, sk)
        return self._keypair

    def generate_native(self) -> None:
        """Generate and load a key without serialising it (what the keygen benchmark times).

        For RSA/ECDSA this excludes DER encoding (SubjectPublicKeyInfo / PKCS#8); liboqs keys
        are raw bytes anyway. ``keypair`` is cleared until ``generate_keypair`` is called.
        """
        self._backend.generate_native()
        self._keypair = None

    def load_keypair(self, kp: KeyPair) -> None:
        if kp.algorithm != self.spec.name:
            raise ValueError(f"key is for {kp.algorithm}, signer is {self.spec.name}")
        self._backend.load(kp.public_key, kp.secret_key)
        self._keypair = kp

    @property
    def keypair(self) -> KeyPair | None:
        return self._keypair

    def sign(self, message: bytes) -> bytes:
        return self._backend.sign(message)

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        return self._backend.verify(message, signature, public_key)

    def sizes(self) -> dict[str, int]:
        """Nominal pk/sk/sig sizes in bytes (classical/hybrid: from a fresh key + signature)."""
        if isinstance(self._backend, _OqsBackend):
            pk, sk, sig = self._backend.lengths
            return {"pk_bytes": pk, "sk_bytes": sk, "sig_bytes": sig}
        with UnifiedSigner(self.spec.name) as probe:
            kp = probe.generate_keypair()
            sig = probe.sign(b"size probe")
        return {
            "pk_bytes": len(kp.public_key),
            "sk_bytes": len(kp.secret_key),
            "sig_bytes": len(sig),
        }

    def close(self) -> None:
        self._backend.close()

    def __enter__(self) -> UnifiedSigner:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# --------------------------------------------------------------------------- key files


def fingerprint(algorithm: str, public_key: bytes) -> str:
    return hashlib.sha256(algorithm.encode() + b"\x00" + public_key).hexdigest()


def short_fingerprint(fp: str) -> str:
    return ":".join(fp[i : i + 4] for i in range(0, 16, 4))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def save_public_key(path: Path, algorithm: str, public_key: bytes) -> None:
    doc = {
        "format": PUBLIC_KEY_FORMAT,
        "alg": algorithm,
        "public_key_b64": _b64(public_key),
        "fingerprint": fingerprint(algorithm, public_key),
    }
    Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _read_key_file(path: Path, fmt: str, fields: tuple[str, ...]) -> dict:
    """Parse and shape-check a key file; every problem becomes a ``ValueError``."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ValueError(f"{path}: not a JSON key file ({e.msg})") from e
    if not isinstance(doc, dict) or doc.get("format") != fmt:
        raise ValueError(f"{path}: not a {fmt} file")
    for field in fields:
        if not isinstance(doc.get(field), str):
            raise ValueError(f"{path}: field {field!r} is missing or not a string")
    try:
        get_algorithm(doc["alg"])
    except KeyError as e:
        raise ValueError(f"{path}: {e.args[0]}") from None
    return doc


def _b64_field(path: Path, doc: dict, field: str) -> bytes:
    try:
        return base64.b64decode(doc[field], validate=True)
    except ValueError as e:
        raise ValueError(f"{path}: field {field!r} is not valid Base64") from e


def load_public_key(path: Path) -> tuple[str, bytes]:
    doc = _read_key_file(path, PUBLIC_KEY_FORMAT, ("alg", "public_key_b64", "fingerprint"))
    alg = doc["alg"]
    pk = _b64_field(path, doc, "public_key_b64")
    if fingerprint(alg, pk) != doc["fingerprint"]:
        raise ValueError(f"{path}: fingerprint does not match key contents")
    return alg, pk


def save_keypair(prefix: Path, kp: KeyPair) -> tuple[Path, Path]:
    prefix = Path(prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    pub = prefix.with_name(prefix.name + ".pub.json")
    key = prefix.with_name(prefix.name + ".key.json")
    save_public_key(pub, kp.algorithm, kp.public_key)
    doc = {
        "format": SECRET_KEY_FORMAT,
        "alg": kp.algorithm,
        "secret_key_b64": _b64(kp.secret_key),
        "public_key_b64": _b64(kp.public_key),
    }
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
    os.chmod(key, 0o600)
    return pub, key


def load_keypair(path: Path) -> KeyPair:
    """Load a secret-key file and check that its public key really belongs to it."""
    doc = _read_key_file(path, SECRET_KEY_FORMAT, ("alg", "public_key_b64", "secret_key_b64"))
    kp = KeyPair(
        doc["alg"],
        _b64_field(path, doc, "public_key_b64"),
        _b64_field(path, doc, "secret_key_b64"),
    )
    with UnifiedSigner(kp.algorithm) as signer:
        try:
            signer.load_keypair(kp)
            probe = b"pqc-pdf key consistency check"
            consistent = signer.verify(probe, signer.sign(probe), kp.public_key)
        except (ValueError, RuntimeError) as e:
            raise ValueError(f"{path}: unusable {kp.algorithm} key: {e}") from e
    if not consistent:
        raise ValueError(f"{path}: the public key does not match the secret key")
    return kp
