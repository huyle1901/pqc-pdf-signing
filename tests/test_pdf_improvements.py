"""Verification checklist, original metadata preservation and CA-certified signers."""

import io

import pytest
from pypdf import PdfReader, PdfWriter

from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf
from pqc_sign.pdf_signer import Status, attack_resign, sign_bytes, verify_bytes
from pqc_sign.pki import (
    issue_certificate,
    load_certificate,
    verify_certificate,
)


@pytest.fixture(scope="module")
def contract(tmp_path_factory):
    return make_contract_pdf(tmp_path_factory.mktemp("c") / "contract.pdf").read_bytes()


@pytest.fixture(scope="module")
def alice():
    s = UnifiedSigner("ML-DSA-65")
    s.generate_keypair()
    yield s
    s.close()


@pytest.fixture(scope="module")
def ca():
    s = UnifiedSigner("ML-DSA-87")
    s.generate_keypair()
    yield s
    s.close()


def _pinned(signer):
    return [(signer.keypair.algorithm, signer.keypair.public_key)]


def _ca_keys(ca):
    return [(ca.keypair.algorithm, ca.keypair.public_key)]


# ------------------------------------------------------------------ checklist


def test_checks_all_true_when_valid(contract, alice):
    r = verify_bytes(sign_bytes(contract, alice), _pinned(alice))
    assert r.status is Status.VALID
    assert r.checks == {"content_intact": True, "no_extra_data": True, "signer_trusted": True}


def test_checks_for_tampered_content(contract, alice):
    signed = bytearray(sign_bytes(contract, alice))
    i = signed.index(b"1,000,000")
    signed[i] = ord("9")
    r = verify_bytes(bytes(signed), _pinned(alice))
    assert r.status is Status.INVALID_SIGNATURE
    assert r.checks["content_intact"] is False
    assert r.checks["signer_trusted"] is True  # the key is Alice's — the content is not


def test_checks_for_appended_data(contract, alice):
    r = verify_bytes(sign_bytes(contract, alice) + b"\n%%EOF\n", _pinned(alice))
    assert r.status is Status.MODIFIED_AFTER_SIGNING
    assert r.checks == {"content_intact": True, "no_extra_data": False, "signer_trusted": True}


def test_checks_for_forgery(contract, alice, tmp_path):
    src = tmp_path / "s.pdf"
    src.write_bytes(sign_bytes(contract, alice))
    attack_resign(src, tmp_path / "f.pdf")
    r = verify_bytes((tmp_path / "f.pdf").read_bytes(), _pinned(alice))
    assert r.status is Status.UNTRUSTED_SIGNER
    assert r.checks == {"content_intact": True, "no_extra_data": True, "signer_trusted": False}


def test_checks_unknown_when_not_signed(contract, alice):
    r = verify_bytes(contract, _pinned(alice))
    assert r.status is Status.NOT_SIGNED
    assert set(r.checks.values()) == {None}


# ------------------------------------------------------------------ metadata preservation


def test_original_title_survives_signing(contract, alice):
    signed = sign_bytes(contract, alice)
    assert PdfReader(io.BytesIO(signed)).metadata.title == "Sales Contract No. 2026/PQC-01"
    assert verify_bytes(signed, _pinned(alice)).status is Status.VALID


def test_unicode_metadata_survives_and_old_signature_fields_dropped(contract, alice):
    w = PdfWriter(io.BytesIO(contract), incremental=True)
    w.add_metadata({"/Author": "Nguyễn Văn A", "/Subject": "Hợp đồng (bản chính)"})
    out = io.BytesIO()
    w.write(out)
    once = sign_bytes(out.getvalue(), alice)
    with UnifiedSigner("ECDSA-P256") as bob:
        bob.generate_keypair()
        twice = sign_bytes(once, bob)
        assert verify_bytes(twice, _pinned(bob)).status is Status.VALID
    meta = PdfReader(io.BytesIO(twice)).metadata
    assert meta["/Author"] == "Nguyễn Văn A" and meta["/Subject"] == "Hợp đồng (bản chính)"
    assert twice.count(b"/PQC_Alg") == 2  # one per signed revision, never duplicated in one dict
    assert meta["/PQC_Alg"] == "ECDSA-P256"


# ------------------------------------------------------------------ certificates (mini CA)


def test_issue_and_verify_certificate(alice, ca):
    kp = alice.keypair
    cert_bytes = issue_certificate(ca, "Alice", kp.algorithm, kp.public_key, days=30)
    cert = load_certificate(cert_bytes)
    assert cert.subject == "Alice" and cert.algorithm == "ML-DSA-65"
    ok, reason = verify_certificate(cert, _ca_keys(ca), at=cert.not_before)
    assert ok, reason


def test_certificate_rejected_for_wrong_ca_tampering_and_expiry(alice, ca):
    kp = alice.keypair
    cert_bytes = issue_certificate(ca, "Alice", kp.algorithm, kp.public_key, days=1)
    cert = load_certificate(cert_bytes)
    with UnifiedSigner("ML-DSA-87") as other:
        other.generate_keypair()
        assert not verify_certificate(cert, _pinned(other), at=cert.not_before)[0]
    assert not verify_certificate(cert, _ca_keys(ca), at="2099-01-01T00:00:00Z")[0]
    forged = cert_bytes.replace(b'"Alice"', b'"Mallo"')
    assert not verify_certificate(load_certificate(forged), _ca_keys(ca), at=cert.not_before)[0]


def test_subject_must_be_printable_ascii(alice, ca):
    kp = alice.keypair
    with pytest.raises(ValueError):
        issue_certificate(ca, "Al(ice)\\", kp.algorithm, kp.public_key)


def test_ca_certified_signer_is_trusted_without_pinning(contract, alice, ca):
    kp = alice.keypair
    cert = issue_certificate(ca, "Alice", kp.algorithm, kp.public_key)
    signed = sign_bytes(contract, alice, certificate=cert)
    r = verify_bytes(signed, [], cas=_ca_keys(ca))
    assert r.status is Status.VALID and r.signer_name == "Alice"
    assert r.checks["signer_trusted"] is True


def test_forgery_without_certificate_is_untrusted_under_ca(contract, alice, ca, tmp_path):
    kp = alice.keypair
    cert = issue_certificate(ca, "Alice", kp.algorithm, kp.public_key)
    src = tmp_path / "s.pdf"
    src.write_bytes(sign_bytes(contract, alice, certificate=cert))
    attack_resign(src, tmp_path / "f.pdf")
    r = verify_bytes((tmp_path / "f.pdf").read_bytes(), [], cas=_ca_keys(ca))
    assert r.status is Status.UNTRUSTED_SIGNER and r.signer_name is None


def test_certificate_for_another_key_refused_at_signing(contract, alice, ca):
    with UnifiedSigner("ML-DSA-65") as bob:
        bk = bob.generate_keypair()
        cert = issue_certificate(ca, "Bob", bk.algorithm, bk.public_key)
    with pytest.raises(ValueError, match="certificate"):
        sign_bytes(contract, alice, certificate=cert)


def test_swapping_the_embedded_certificate_breaks_the_signature(contract, alice, ca):
    kp = alice.keypair
    c1 = issue_certificate(ca, "Alice", kp.algorithm, kp.public_key)
    c2 = issue_certificate(ca, "Alice B", kp.algorithm, kp.public_key)
    import base64

    signed = sign_bytes(contract, alice, certificate=c1)
    swapped = signed.replace(base64.b64encode(c1), base64.b64encode(c2))
    assert verify_bytes(swapped, [], cas=_ca_keys(ca)).status is not Status.VALID
