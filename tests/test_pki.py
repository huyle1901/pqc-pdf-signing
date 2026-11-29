"""Unit tests for the mini certificate authority (pqc_sign.pki)."""

import base64
import dataclasses
import json
from datetime import UTC, datetime, timedelta

import pytest

from pqc_sign import pki
from pqc_sign.crypto_wrapper import UnifiedSigner, fingerprint

NOW = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def ca():
    with UnifiedSigner("ML-DSA-44") as s:
        s.generate_keypair()
        yield s


@pytest.fixture(scope="module")
def alice():
    with UnifiedSigner("ECDSA-P256") as s:
        s.generate_keypair()
        yield s


@pytest.fixture(scope="module")
def cert_bytes(ca, alice):
    return pki.issue_certificate(
        ca, "Alice", "ECDSA-P256", alice.keypair.public_key, days=30, now=NOW
    )


@pytest.fixture()
def ca_keys(ca):
    return [(ca.keypair.algorithm, ca.keypair.public_key)]


AT = "2026-11-10T00:00:00Z"


def test_issue_and_load_roundtrip(ca, alice, cert_bytes):
    cert = pki.load_certificate(cert_bytes)
    assert cert.subject == "Alice" and cert.algorithm == "ECDSA-P256"
    assert cert.public_key == alice.keypair.public_key
    assert cert.not_before == "2026-11-01T12:00:00Z" and cert.not_after == "2026-12-01T12:00:00Z"
    assert cert.issuer_algorithm == "ML-DSA-44"
    assert cert.issuer_fingerprint == fingerprint("ML-DSA-44", ca.keypair.public_key)
    assert cert.key_fingerprint == fingerprint("ECDSA-P256", alice.keypair.public_key)


def test_certificate_encoding_is_canonical_json(cert_bytes):
    doc = json.loads(cert_bytes)
    assert cert_bytes == json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def test_valid_certificate_verifies(ca_keys, cert_bytes):
    ok, reason = pki.verify_certificate(pki.load_certificate(cert_bytes), ca_keys, AT)
    assert ok and reason.startswith("certified by CA ")


@pytest.mark.parametrize("subject", ["", "x" * 65, "Al(ice", "Al\\ice", "Alicé", "tab\there"])
def test_bad_subjects_are_refused(ca, alice, subject):
    with pytest.raises(ValueError, match="subject"):
        pki.issue_certificate(ca, subject, "ECDSA-P256", alice.keypair.public_key)


def test_subject_of_max_length_is_accepted(ca, alice):
    cert = pki.issue_certificate(ca, "x" * 64, "ECDSA-P256", alice.keypair.public_key, now=NOW)
    assert pki.load_certificate(cert).subject == "x" * 64


def test_unknown_subject_algorithm_is_refused(ca, alice):
    with pytest.raises(KeyError):
        pki.issue_certificate(ca, "Alice", "NOPE-1", alice.keypair.public_key)


def test_ca_without_key_cannot_issue(alice):
    with UnifiedSigner("ML-DSA-44") as keyless:
        with pytest.raises(RuntimeError, match="no key loaded"):
            pki.issue_certificate(keyless, "Alice", "ECDSA-P256", alice.keypair.public_key)


def test_default_validity_is_one_year_from_now(ca, alice):
    cert = pki.load_certificate(
        pki.issue_certificate(ca, "Alice", "ECDSA-P256", alice.keypair.public_key)
    )
    start = datetime.strptime(cert.not_before, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    end = datetime.strptime(cert.not_after, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert end - start == timedelta(days=365)
    assert abs(datetime.now(UTC) - start) < timedelta(minutes=1)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        b'{"tbs": 3}',
        b'{"tbs": {"format": "other"}, "signature_b64": ""}',
        b'{"tbs": {"format": "pqc-pdf-cert-v1"}, "signature_b64": ""}',  # fields missing
    ],
)
def test_malformed_certificates_raise_value_error(data):
    with pytest.raises(ValueError, match="malformed certificate|not a pqc-pdf"):
        pki.load_certificate(data)


def test_non_base64_fields_raise_value_error(cert_bytes):
    doc = json.loads(cert_bytes)
    doc["signature_b64"] = "***not base64***"
    with pytest.raises(ValueError, match="malformed certificate"):
        pki.load_certificate(json.dumps(doc).encode())


def test_untrusted_issuer(cert_bytes):
    with UnifiedSigner("ML-DSA-44") as other:
        other.generate_keypair()
        keys = [(other.keypair.algorithm, other.keypair.public_key)]
    ok, reason = pki.verify_certificate(pki.load_certificate(cert_bytes), keys, AT)
    assert not ok and "untrusted CA" in reason
    ok, reason = pki.verify_certificate(pki.load_certificate(cert_bytes), [], AT)
    assert not ok and "untrusted CA" in reason


def test_issuer_algorithm_mismatch(ca_keys, cert_bytes):
    cert = dataclasses.replace(pki.load_certificate(cert_bytes), issuer_algorithm="ML-DSA-65")
    ok, reason = pki.verify_certificate(cert, ca_keys, AT)
    assert not ok and "issuer algorithm mismatch" in reason


def test_unknown_issuer_algorithm(cert_bytes):
    cert = dataclasses.replace(
        pki.load_certificate(cert_bytes),
        issuer_algorithm="BOGUS",
        issuer_fingerprint=fingerprint("BOGUS", b"pk"),
    )
    ok, reason = pki.verify_certificate(cert, [("BOGUS", b"pk")], AT)
    assert not ok and "issuer algorithm unknown" in reason


def test_tampered_subject_breaks_signature(ca_keys, cert_bytes):
    doc = json.loads(cert_bytes)
    doc["tbs"]["subject"] = "Mallory"
    cert = pki.load_certificate(json.dumps(doc).encode())
    ok, reason = pki.verify_certificate(cert, ca_keys, AT)
    assert not ok and "signature is invalid" in reason


def test_garbage_signature_is_invalid_not_an_exception(ca_keys, cert_bytes):
    doc = json.loads(cert_bytes)
    doc["signature_b64"] = base64.b64encode(b"short").decode()
    ok, reason = pki.verify_certificate(pki.load_certificate(json.dumps(doc).encode()), ca_keys, AT)
    assert not ok and "signature is invalid" in reason


@pytest.mark.parametrize(
    ("at", "valid"),
    [
        ("2026-11-01T11:59:59Z", False),
        ("2026-11-01T12:00:00Z", True),  # inclusive start
        ("2026-12-01T12:00:00Z", True),  # inclusive end
        ("2026-12-01T12:00:01Z", False),
    ],
)
def test_validity_window_boundaries(ca_keys, cert_bytes, at, valid):
    ok, reason = pki.verify_certificate(pki.load_certificate(cert_bytes), ca_keys, at)
    assert ok is valid
    if not valid:
        assert "not valid at signing time" in reason


def test_certificate_file_roundtrip_and_validation(tmp_path, cert_bytes):
    path = tmp_path / "alice.cert.json"
    pki.save_certificate(path, cert_bytes)
    assert path.read_bytes() == cert_bytes + b"\n"
    assert pki.read_certificate_file(path) == cert_bytes
    path.write_bytes(b"garbage")
    with pytest.raises(ValueError, match="malformed certificate"):
        pki.read_certificate_file(path)
