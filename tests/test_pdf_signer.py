import io

import pytest
from pypdf import PdfReader, PdfWriter

from pqc_sign.crypto_wrapper import UnifiedSigner, save_keypair
from pqc_sign.fixtures import make_contract_pdf, make_synthetic_pdf
from pqc_sign.pdf_signer import (
    Status,
    inspect_pdf,
    load_trusted_keys,
    sign_bytes,
    sign_pdf,
    verify_bytes,
    verify_pdf,
)


@pytest.fixture(scope="module")
def contract(tmp_path_factory):
    return make_contract_pdf(tmp_path_factory.mktemp("pdf") / "contract.pdf")


@pytest.fixture(scope="module")
def alice():
    s = UnifiedSigner("ML-DSA-65")
    s.generate_keypair()
    yield s
    s.close()


def _trusted(signer):
    kp = signer.keypair
    return [(kp.algorithm, kp.public_key)]


def _append_update(data: bytes, **meta) -> bytes:
    w = PdfWriter(io.BytesIO(data), incremental=True)
    w.add_metadata(meta)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


@pytest.mark.parametrize("encoding", ["base64", "binary"])
def test_sign_keeps_original_prefix_and_one_eof(contract, alice, encoding):
    original = contract.read_bytes()
    signed = sign_bytes(original, alice, encoding=encoding)
    assert signed[: len(original)] == original
    assert signed[len(original) :].count(b"%%EOF") == 1
    assert len(PdfReader(io.BytesIO(signed)).pages) >= 1


@pytest.mark.parametrize(
    "alg",
    ["ML-DSA-65", "SLH-DSA-SHA2-128f", "ECDSA-P256", "RSA-2048", "Hybrid-ECDSA-P256+ML-DSA-44"],
)
def test_valid_with_trusted_key(contract, tmp_path, alg):
    with UnifiedSigner(alg) as s:
        s.generate_keypair()
        res = sign_pdf(contract, tmp_path / "signed.pdf", s)
        assert res.original_bytes == contract.stat().st_size
        assert res.signed_bytes == (tmp_path / "signed.pdf").stat().st_size
        v = verify_pdf(tmp_path / "signed.pdf", _trusted(s))
    assert v.status is Status.VALID, v.detail
    assert v.info.alg == alg


def test_binary_encoding_smaller_than_base64(contract, alice):
    original = contract.read_bytes()
    b64 = sign_bytes(original, alice, encoding="base64")
    binary = sign_bytes(original, alice, encoding="binary")
    assert len(binary) < len(b64)
    assert verify_bytes(binary, _trusted(alice)).status is Status.VALID


def test_not_signed(contract, alice):
    assert verify_pdf(contract, _trusted(alice)).status is Status.NOT_SIGNED


def test_non_pdf_bytes_not_signed(alice):
    r = verify_bytes(b"hello, not a pdf", _trusted(alice))
    assert r.status is Status.NOT_SIGNED and "PDF" in r.detail


def test_content_byte_flip_invalid(contract, alice):
    signed = bytearray(sign_bytes(contract.read_bytes(), alice))
    i = signed.index(b"1,000,000")
    signed[i] = ord("9")
    assert verify_bytes(bytes(signed), _trusted(alice)).status is Status.INVALID_SIGNATURE


def test_wrong_trusted_key_untrusted(contract, alice):
    signed = sign_bytes(contract.read_bytes(), alice)
    with UnifiedSigner("ML-DSA-65") as bob:
        bob.generate_keypair()
        assert verify_bytes(signed, _trusted(bob)).status is Status.UNTRUSTED_SIGNER
    assert verify_bytes(signed, []).status is Status.UNTRUSTED_SIGNER


def test_appended_update_modified_after_signing(contract, alice):
    signed = sign_bytes(contract.read_bytes(), alice)
    appended = _append_update(signed, **{"/Title": "changed later"})
    assert verify_bytes(appended, _trusted(alice)).status is Status.MODIFIED_AFTER_SIGNING


def test_trailing_garbage_modified_after_signing(contract, alice):
    signed = sign_bytes(contract.read_bytes(), alice)
    r = verify_bytes(signed + b"\nmalicious trailer", _trusted(alice))
    assert r.status is Status.MODIFIED_AFTER_SIGNING


def test_edited_signed_at_not_valid(contract, alice):
    signed = sign_bytes(contract.read_bytes(), alice)
    edited = _append_update(signed, **{"/PQC_SignedAt": "2020-01-01T00:00:00Z"})
    assert verify_bytes(edited, _trusted(alice)).status in {
        Status.INVALID_SIGNATURE,
        Status.MODIFIED_AFTER_SIGNING,
    }
    # in-place edit of the same length inside the signature update (pypdf escapes "-",
    # so flip the first digit after the key rather than searching for the plain string)
    start = signed.rindex(b"/PQC_SignedAt (") + len(b"/PQC_SignedAt (")
    forged = bytearray(signed)
    forged[start] = ord("1") if forged[start] != ord("1") else ord("3")
    assert verify_bytes(bytes(forged), _trusted(alice)).status is Status.INVALID_SIGNATURE


def inspect_pdf_bytes(data):
    from pqc_sign.pdf_signer import _read_info

    return _read_info(data)


def test_signed_length_beyond_file_invalid(contract, alice):
    signed = sign_bytes(contract.read_bytes(), alice)
    length = str(contract.stat().st_size).encode()
    forged = signed.replace(b"/PQC_SignedLength " + length, b"/PQC_SignedLength 9" + length[1:])
    r = verify_bytes(forged, _trusted(alice))
    assert r.status is Status.INVALID_SIGNATURE


def test_resign_signed_pdf_valid_for_new_signer(contract, alice):
    first = sign_bytes(contract.read_bytes(), alice)
    with UnifiedSigner("SLH-DSA-SHA2-128f") as carol:
        carol.generate_keypair()
        second = sign_bytes(first, carol)
        r = verify_bytes(second, _trusted(carol))
    assert r.status is Status.VALID and r.info.alg == "SLH-DSA-SHA2-128f"


def test_trust_store_directory(contract, alice, tmp_path):
    store = tmp_path / "trust"
    save_keypair(store / "alice", alice.keypair)
    (store / "alice.key.json").unlink()  # a trust store holds public keys only
    trusted = load_trusted_keys(store=store)
    assert trusted == _trusted(alice)
    signed = sign_bytes(contract.read_bytes(), alice)
    assert verify_bytes(signed, trusted).status is Status.VALID


def test_load_trusted_keys_from_files(alice, tmp_path):
    pub, _ = save_keypair(tmp_path / "alice", alice.keypair)
    assert load_trusted_keys([pub]) == _trusted(alice)


def test_inspect_roundtrip(contract, alice, tmp_path):
    sign_pdf(contract, tmp_path / "s.pdf", alice, signed_at="2026-11-10T08:00:00Z")
    info = inspect_pdf(tmp_path / "s.pdf")
    assert info.alg == "ML-DSA-65"
    assert info.digest_alg == "sha384"
    assert info.signed_at == "2026-11-10T08:00:00Z"
    assert info.signed_length == contract.stat().st_size
    assert info.public_key == alice.keypair.public_key
    assert len(info.signature) == 3309
    assert inspect_pdf(contract) is None


def test_digest_alg_matches_registry(contract):
    with UnifiedSigner("ML-DSA-87") as s:
        s.generate_keypair()
        info = inspect_pdf_bytes(sign_bytes(contract.read_bytes(), s))
    assert info.digest_alg == "sha512"


def test_large_pdf_prefix_preserved(tmp_path, alice):
    p = make_synthetic_pdf(tmp_path / "big.pdf", 5 * 1024 * 1024)
    original = p.read_bytes()
    signed = sign_bytes(original, alice)
    assert signed.startswith(original)
    assert verify_bytes(signed, _trusted(alice)).status is Status.VALID


def test_status_exit_codes():
    assert [s.exit_code for s in Status] == [0, 2, 3, 4, 5]


# ---------------------------------------------------------------- hardening (review C1 / I1)


def _shadow_update(signed: bytes) -> bytes:
    """Attacker without the secret key: keep the signed bytes and the /PQC_* fields, but write
    a replacement incremental update that also overrides the page content."""
    from pypdf.generic import DecodedStreamObject, NameObject, NumberObject

    old = PdfReader(io.BytesIO(signed)).trailer["/Info"]
    length = int(old["/PQC_SignedLength"])
    w = PdfWriter(io.BytesIO(signed[:length]), incremental=True)
    copied = {k: str(v) for k, v in old.items() if k.startswith("/PQC_")}
    copied.pop("/PQC_SignedLength", None)
    w.add_metadata(copied)
    w._info[NameObject("/PQC_SignedLength")] = NumberObject(length)
    page = w.pages[0]
    st = DecodedStreamObject()
    st.set_data(page.get_contents().get_data().replace(b"1,000,000", b"9,000,000"))
    page[NameObject("/Contents")] = w._add_object(st)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def test_shadow_update_overriding_page_content_is_rejected(contract, alice):
    forged = _shadow_update(sign_bytes(contract.read_bytes(), alice))
    assert "9,000,000" in PdfReader(io.BytesIO(forged)).pages[0].extract_text()
    assert verify_bytes(forged, _trusted(alice)).status is not Status.VALID


@pytest.mark.parametrize("first", ["base64", "binary"])
def test_resign_with_binary_after_any_encoding_is_valid(contract, alice, first):
    once = sign_bytes(contract.read_bytes(), alice, encoding=first)
    with UnifiedSigner("ML-DSA-44") as bob:
        bob.generate_keypair()
        twice = sign_bytes(once, bob, encoding="binary")
        r = verify_bytes(twice, _trusted(bob))
    assert r.status is Status.VALID and r.info.alg == "ML-DSA-44" and len(r.info.signature) == 2420


@pytest.mark.parametrize("encoding", ["base64", "binary"])
def test_sign_pdf_whose_last_section_is_an_xref_stream(contract, alice, encoding):
    original = _append_update(contract.read_bytes(), **{"/Title": "edited before signing"})
    signed = sign_bytes(original, alice, encoding=encoding)
    assert verify_bytes(signed, _trusted(alice)).status is Status.VALID
    assert len(PdfReader(io.BytesIO(signed)).pages) >= 1


def test_base64_signature_is_stored_verbatim(contract, alice):
    import base64 as b64

    signed = sign_bytes(contract.read_bytes(), alice)
    info = inspect_pdf_bytes(signed)
    assert b64.b64encode(info.signature) in signed  # no PDF-string escaping overhead


def test_sign_rejects_mismatched_keypair(contract):
    from pqc_sign.crypto_wrapper import KeyPair

    with UnifiedSigner("ML-DSA-44") as a, UnifiedSigner("ML-DSA-44") as b:
        ka, kb = a.generate_keypair(), b.generate_keypair()
        a.load_keypair(KeyPair("ML-DSA-44", kb.public_key, ka.secret_key))
        with pytest.raises(ValueError, match="does not match"):
            sign_bytes(contract.read_bytes(), a)


def test_sign_rejects_encrypted_pdf(tmp_path, alice):
    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.encrypt("secret")
    buf = io.BytesIO()
    w.write(buf)
    with pytest.raises(ValueError, match="encrypted"):
        sign_bytes(buf.getvalue(), alice)
