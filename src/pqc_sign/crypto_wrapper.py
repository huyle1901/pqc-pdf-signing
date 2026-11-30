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
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from pqc_sign.algorithms import get_algorithm
from pqc_sign.backends import (  # noqa: F401 — re-exported for existing importers
    HYBRID_LABEL,
    HYBRID_NAME,
    create,
    pack_parts,
    unpack_parts,
)

PUBLIC_KEY_FORMAT = "pqc-pdf-public-key-v1"
SECRET_KEY_FORMAT = "pqc-pdf-secret-key-v1"


@dataclass(frozen=True)
class KeyPair:
    algorithm: str
    public_key: bytes
    secret_key: bytes


# --------------------------------------------------------------------------- facade


class UnifiedSigner:
    """Uniform keygen/sign/verify for every algorithm in :mod:`pqc_sign.algorithms`."""

    def __init__(self, name: str):
        self.spec = get_algorithm(name)
        self._backend = create(self.spec)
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
        """Structural check, then cryptographic check; never raises for bad input."""
        try:
            if not self._backend.well_formed(signature, public_key):
                return False
            return self._backend.verify_unchecked(message, signature, public_key)
        except (ValueError, TypeError, RuntimeError, InvalidSignature, UnsupportedAlgorithm):
            return False

    def sizes(self) -> dict[str, int]:
        """Nominal pk/sk/sig sizes in bytes.

        Backends with fixed sizes report them directly (ECDSA: DER sizes with the signature
        upper bound); only RSA is probed with a fresh key and one signature.
        """
        nominal = self._backend.nominal_sizes()
        if nominal is not None:
            pk, sk, sig = nominal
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
