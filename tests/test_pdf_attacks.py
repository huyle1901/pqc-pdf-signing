import pytest
from pypdf import PdfReader

from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf
from pqc_sign.pdf_signer import Status, attack_resign, sign_pdf, tamper_pdf, verify_pdf


@pytest.fixture()
def signed(tmp_path):
    contract = make_contract_pdf(tmp_path / "contract.pdf")
    s = UnifiedSigner("ML-DSA-65")
    s.generate_keypair()
    out = tmp_path / "signed.pdf"
    sign_pdf(contract, out, s)
    yield out, [(s.keypair.algorithm, s.keypair.public_key)]
    s.close()


def test_tamper_makes_invalid_and_file_still_parses(signed, tmp_path):
    path, trusted = signed
    offset = tamper_pdf(path, tmp_path / "t.pdf")
    data = (tmp_path / "t.pdf").read_bytes()
    assert data[offset : offset + 9] == b"9,000,000"
    assert len(PdfReader(tmp_path / "t.pdf").pages) >= 1
    assert verify_pdf(tmp_path / "t.pdf", trusted).status is Status.INVALID_SIGNATURE


def test_tamper_unsigned_pdf(tmp_path):
    contract = make_contract_pdf(tmp_path / "c.pdf")
    tamper_pdf(contract, tmp_path / "t.pdf")
    assert b"9,000,000" in (tmp_path / "t.pdf").read_bytes()


def test_tamper_missing_text_raises(signed, tmp_path):
    path, _ = signed
    with pytest.raises(ValueError, match="12,345"):
        tamper_pdf(path, tmp_path / "t.pdf", find="12,345", replace="99,999")


def test_tamper_length_mismatch_raises(signed, tmp_path):
    path, _ = signed
    with pytest.raises(ValueError, match="same length"):
        tamper_pdf(path, tmp_path / "t.pdf", find="1,000,000", replace="10,000,000")


def test_attack_resign_untrusted_with_real_key(signed, tmp_path):
    path, trusted = signed
    attack_resign(path, tmp_path / "forged.pdf")
    r = verify_pdf(tmp_path / "forged.pdf", trusted)
    assert r.status is Status.UNTRUSTED_SIGNER
    assert r.info.alg == "ML-DSA-65"


def test_attack_resign_valid_if_attacker_key_trusted(signed, tmp_path):
    # This is exactly why the embedded key must never be trusted on its own.
    path, _ = signed
    attacker = attack_resign(path, tmp_path / "forged.pdf")
    r = verify_pdf(tmp_path / "forged.pdf", [(attacker.algorithm, attacker.public_key)])
    assert r.status is Status.VALID


def test_attack_resign_changes_amount_and_drops_old_signature(signed, tmp_path):
    path, _ = signed
    attack_resign(path, tmp_path / "forged.pdf")
    data = (tmp_path / "forged.pdf").read_bytes()
    assert b"9,000,000" in data and b"1,000,000" not in data
    assert data.count(b"/PQC_Signature ") == 1


def test_attack_resign_other_algorithm(signed, tmp_path):
    path, trusted = signed
    kp = attack_resign(path, tmp_path / "forged.pdf", algorithm="ECDSA-P256")
    assert kp.algorithm == "ECDSA-P256"
    assert verify_pdf(tmp_path / "forged.pdf", trusted).status is Status.UNTRUSTED_SIGNER


def test_flip_byte_inside_a_signed_stream(signed, tmp_path):
    from pqc_sign.pdf_signer import flip_byte_pdf, inspect_pdf

    path, trusted = signed
    offset = flip_byte_pdf(path, tmp_path / "f.pdf")
    data = path.read_bytes()
    assert 0 < offset < inspect_pdf(path).signed_length
    # the flipped byte lies inside stream data, so the PDF structure stays parseable
    assert data.rfind(b"stream", 0, offset) > data.rfind(b"endstream", 0, offset)
    a, b = path.read_bytes(), (tmp_path / "f.pdf").read_bytes()
    assert len(a) == len(b) and sum(x != y for x, y in zip(a, b, strict=True)) == 1
    assert verify_pdf(tmp_path / "f.pdf", trusted).status is Status.INVALID_SIGNATURE


def test_flip_byte_offset_out_of_range(signed, tmp_path):
    from pqc_sign.pdf_signer import flip_byte_pdf

    path, _ = signed
    with pytest.raises(ValueError, match="offset"):
        flip_byte_pdf(path, tmp_path / "f.pdf", offset=10**9)


def test_flip_byte_skips_empty_streams(tmp_path):
    from pqc_sign.pdf_signer import flip_byte_pdf

    data = (
        b"%PDF-1.4\n1 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n"
        b"2 0 obj\n<< /Length 10 >>\nstream\n0123456789\nendstream\nendobj\n%%EOF\n"
    )
    src = tmp_path / "s.pdf"
    src.write_bytes(data)
    offset = flip_byte_pdf(src, tmp_path / "f.pdf")
    assert data[offset : offset + 1] in b"0123456789"
