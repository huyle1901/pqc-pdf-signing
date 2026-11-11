"""A minimal certificate authority (CA) for the demo's trust model.

A certificate binds a subject name to a signer's public key and is signed by the CA's key with
any algorithm from the registry (post-quantum by default). A verifier that trusts the CA's
public key can then trust every key the CA has certified — the idea behind X.509/PKI, without
ASN.1: the to-be-signed part is canonical JSON.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pqc_sign.algorithms import get_algorithm
from pqc_sign.crypto_wrapper import UnifiedSigner, fingerprint

CERT_FORMAT = "pqc-pdf-cert-v1"
_TIME = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class Certificate:
    subject: str
    algorithm: str
    public_key: bytes
    not_before: str
    not_after: str
    issuer_algorithm: str
    issuer_fingerprint: str
    signature: bytes
    tbs: bytes  # canonical to-be-signed bytes

    @property
    def key_fingerprint(self) -> str:
        return fingerprint(self.algorithm, self.public_key)


def _canonical(doc: dict) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _check_subject(subject: str) -> None:
    if not subject or len(subject) > 64:
        raise ValueError("subject must be 1-64 characters")
    if any(c in subject for c in "\\()") or not all(" " <= c <= "~" for c in subject):
        raise ValueError("subject must be printable ASCII without backslashes or parentheses")


def issue_certificate(
    ca: UnifiedSigner,
    subject: str,
    algorithm: str,
    public_key: bytes,
    days: int = 365,
    now: datetime | None = None,
) -> bytes:
    """Return a certificate (canonical JSON bytes) for ``public_key`` signed by ``ca``."""
    _check_subject(subject)
    get_algorithm(algorithm)
    if ca.keypair is None:
        raise RuntimeError("the CA signer has no key loaded")
    start = (now or datetime.now(UTC)).replace(microsecond=0)
    tbs = {
        "format": CERT_FORMAT,
        "subject": subject,
        "alg": algorithm,
        "public_key_b64": base64.b64encode(public_key).decode("ascii"),
        "not_before": start.strftime(_TIME),
        "not_after": (start + timedelta(days=days)).strftime(_TIME),
        "issuer_alg": ca.keypair.algorithm,
        "issuer_fingerprint": fingerprint(ca.keypair.algorithm, ca.keypair.public_key),
    }
    signature = ca.sign(_canonical(tbs))
    return _canonical({"tbs": tbs, "signature_b64": base64.b64encode(signature).decode("ascii")})


def load_certificate(data: bytes) -> Certificate:
    """Parse certificate bytes; raises ``ValueError`` if they are malformed."""
    try:
        doc = json.loads(data)
        tbs = doc["tbs"]
        if not isinstance(tbs, dict) or tbs.get("format") != CERT_FORMAT:
            raise ValueError("not a pqc-pdf certificate")
        return Certificate(
            subject=str(tbs["subject"]),
            algorithm=str(tbs["alg"]),
            public_key=base64.b64decode(tbs["public_key_b64"], validate=True),
            not_before=str(tbs["not_before"]),
            not_after=str(tbs["not_after"]),
            issuer_algorithm=str(tbs["issuer_alg"]),
            issuer_fingerprint=str(tbs["issuer_fingerprint"]),
            signature=base64.b64decode(doc["signature_b64"], validate=True),
            tbs=_canonical(tbs),
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
        raise ValueError(f"malformed certificate: {e}") from e


def verify_certificate(
    cert: Certificate, ca_keys: list[tuple[str, bytes]], at: str
) -> tuple[bool, str]:
    """Check the CA signature and the validity period at time ``at`` (ISO-8601 UTC)."""
    issuer = next(
        ((alg, pk) for alg, pk in ca_keys if fingerprint(alg, pk) == cert.issuer_fingerprint),
        None,
    )
    if issuer is None:
        return False, "certificate issued by an untrusted CA"
    if issuer[0] != cert.issuer_algorithm:
        return False, "certificate issuer algorithm mismatch"
    try:
        with UnifiedSigner(issuer[0]) as verifier:
            if not verifier.verify(cert.tbs, cert.signature, issuer[1]):
                return False, "certificate signature is invalid"
    except KeyError:
        return False, "certificate issuer algorithm unknown"
    if not cert.not_before <= at <= cert.not_after:
        return False, "certificate not valid at signing time"
    return True, f"certified by CA {cert.issuer_fingerprint[:16]}"


def save_certificate(path: Path, data: bytes) -> None:
    Path(path).write_bytes(data + b"\n")


def read_certificate_file(path: Path) -> bytes:
    data = Path(path).read_bytes().strip()
    load_certificate(data)  # validate early
    return data
