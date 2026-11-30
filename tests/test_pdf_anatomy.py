import base64
import re

import pytest
from pypdf import PdfReader

from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf
from pqc_sign.pdf_anatomy import segments
from pqc_sign.pdf_signer import (
    FaultySigner,
    Status,
    _read_info,
    shadow_supported,
    shadow_update_bytes,
    sign_bytes,
    verify_bytes,
)


@pytest.fixture(scope="module")
def contract(tmp_path_factory):
    return make_contract_pdf(tmp_path_factory.mktemp("anat") / "c.pdf").read_bytes()


@pytest.fixture(scope="module")
def signer():
    with UnifiedSigner("ML-DSA-44") as s:
        s.generate_keypair()
        yield s


def _text(data: bytes) -> str:
    import io

    return "".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def _assert_contiguous(segs, size):
    assert segs[0]["start"] == 0 and segs[-1]["end"] == size
    for a, b in zip(segs, segs[1:], strict=False):
        assert a["end"] == b["start"]
    assert all(s["start"] < s["end"] and s["label"] for s in segs)


def test_segments_contiguous_and_typed(contract, signer):
    unsigned = segments(contract)
    assert [s["kind"] for s in unsigned] == ["original"]
    _assert_contiguous(unsigned, len(contract))
    assert segments(b"not a pdf")[0]["kind"] == "original"
    for enc in ("base64", "binary"):
        signed = sign_bytes(contract, signer, encoding=enc)
        segs = segments(signed)
        _assert_contiguous(segs, len(signed))
        assert [s["kind"] for s in segs] == ["original", "update", "signature", "update"]
        assert segs[0]["end"] == len(contract)
        assert segs[0]["label"] == "Signed range"
        assert segs[1]["label"] == "Signature update, fields"
        assert segs[2]["label"] == f"Signature value, {signer.keypair.algorithm}"
        assert segs[3]["label"] == "Signature update, trailer"


@pytest.mark.parametrize("enc", ["base64", "binary"])
def test_signature_segment_matches_info(contract, signer, enc):
    signed = sign_bytes(contract, signer, encoding=enc)
    sig = next(s for s in segments(signed) if s["kind"] == "signature")
    raw = signed[sig["start"] : sig["end"]]
    info = _read_info(signed)
    decoded = base64.b64decode(raw) if enc == "base64" else raw
    assert decoded == info.signature


def test_shadow_update_reads_changed_amount_but_is_modified(contract, signer):
    signed = sign_bytes(contract, signer)
    shadow = shadow_update_bytes(signed)
    assert shadow.startswith(signed)
    assert "9,000,000" in _text(shadow) and "1,000,000" not in _text(shadow)
    trusted = [(signer.keypair.algorithm, signer.keypair.public_key)]
    r = verify_bytes(shadow, trusted)
    assert r.status is Status.MODIFIED_AFTER_SIGNING
    assert r.checks["content_intact"] is True and r.checks["no_extra_data"] is False


def test_shadow_segments_mark_appended(contract, signer):
    signed = sign_bytes(contract, signer)
    segs = segments(shadow_update_bytes(signed))
    _assert_contiguous(segs, len(shadow_update_bytes(signed)))
    assert segs[-1]["kind"] == "appended"
    assert segs[-1]["start"] == len(signed)
    assert [s["kind"] for s in segs[:-1]] == ["original", "update", "signature", "update"]


def test_segments_after_tampered_update_are_appended(contract, signer):
    signed = bytearray(sign_bytes(contract, signer))
    signed[len(contract) + 3] ^= 1  # corrupt the canonical update itself
    segs = segments(bytes(signed))
    assert [s["kind"] for s in segs] == ["original", "appended"]


def test_shadow_update_without_amount_raises(contract, signer):
    signed = sign_bytes(contract, signer)
    with pytest.raises(ValueError, match="not found"):
        shadow_update_bytes(signed, find="12,345")
    with pytest.raises(ValueError, match="not signed"):
        shadow_update_bytes(contract)
    with pytest.raises(ValueError, match="not signed"):
        shadow_update_bytes(b"not a pdf")


@pytest.mark.parametrize("alg", ["SLH-DSA-SHA2-128f", "ML-DSA-44"])
def test_faulty_signature_is_caught_before_writing(contract, alg):
    with UnifiedSigner(alg) as s:
        s.generate_keypair()
        with pytest.raises(ValueError, match="self-check"):
            sign_bytes(contract, FaultySigner(s, layer_offset=100))


def test_faulty_signer_flips_exactly_one_byte(monkeypatch):
    with UnifiedSigner("ML-DSA-44") as s:
        s.generate_keypair()
        genuine = []
        real_sign = s.sign

        def capture(message):
            genuine.append(real_sign(message))
            return genuine[-1]

        monkeypatch.setattr(s, "sign", capture)
        bad = FaultySigner(s, layer_offset=5).sign(b"m")
        diff = [i for i, (a, b) in enumerate(zip(genuine[0], bad, strict=True)) if a != b]
        assert diff == [5]
        assert not s.verify(b"m", bad, s.keypair.public_key)


@pytest.mark.parametrize("offset", [-1, 10**6])
def test_faulty_signer_rejects_out_of_range_offset(offset):
    with UnifiedSigner("ML-DSA-44") as s:
        s.generate_keypair()
        with pytest.raises(ValueError, match="outside the signature"):
            FaultySigner(s, layer_offset=offset).sign(b"m")


def test_labels_are_names_without_byte_numbers(contract, signer):
    """Range and size come from start/end only; the UI composes them once."""
    signed = sign_bytes(contract, signer)
    broken = bytearray(signed)
    broken[len(contract) + 3] ^= 1
    for data in (contract, signed, signed + b"x", bytes(broken)):
        for s in segments(data):
            assert not re.search(r"\bbytes?\b|\(\S+ B\)|\d,\d{3}", s["label"]), s


def test_segments_empty_and_labels(contract, signer):
    assert segments(b"") == []
    signed = sign_bytes(contract, signer)
    assert segments(signed + b"x")[-1]["label"].startswith("Appended after")
    broken = bytearray(signed)
    broken[len(contract) + 3] ^= 1
    assert segments(bytes(broken))[-1]["label"].startswith("Bytes after the signed content")


def _dangling_contents(contract):
    return contract.replace(b"/Contents 4 0 R", b"/Contents 999 0 R")


def test_shadow_update_reports_structural_errors_as_value_error(contract, signer):
    broken = _dangling_contents(contract)
    assert broken != contract
    signed = sign_bytes(broken, signer)
    with pytest.raises(ValueError, match="cannot rewrite this document"):
        shadow_update_bytes(signed)


def test_shadow_supported_never_raises(contract, signer):
    signed = sign_bytes(contract, signer)
    assert shadow_supported(signed, "1,000,000") is True
    assert shadow_supported(signed, "12,345") is False
    assert shadow_supported(b"not a pdf", "1,000,000") is False
    assert shadow_supported(sign_bytes(_dangling_contents(contract), signer), "1,000,000") is False
