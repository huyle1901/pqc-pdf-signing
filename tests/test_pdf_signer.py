import dataclasses
import io

import pytest
from pypdf import PdfReader, PdfWriter

from pqc_sign.crypto_wrapper import UnifiedSigner, save_keypair
from pqc_sign.fixtures import make_contract_pdf, make_synthetic_pdf
from pqc_sign.pdf_signer import (
    SelfCheckError,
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
        with pytest.raises(SelfCheckError, match="self-check"):
            sign_bytes(contract.read_bytes(), a)


def test_sign_rejects_encrypted_pdf(tmp_path, alice):
    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.encrypt("secret")
    buf = io.BytesIO()
    w.write(buf)
    with pytest.raises(ValueError, match="encrypted"):
        sign_bytes(buf.getvalue(), alice)


# ------------------------------------------------- crafted inputs: unit tests for edge branches


def _minimal_pdf(info: bool = False) -> bytes:
    """A hand-built one-page PDF; with ``info=False`` the trailer has no /Info dictionary."""
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
    ]
    if info:
        objs.append(b"<< /Title (Hand made) >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    trailer = f"/Size {len(objs) + 1} /Root 1 0 R" + (" /Info 4 0 R" if info else "")
    out += f"trailer\n<< {trailer} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def _with_info(signed: bytes, **changes) -> bytes:
    """Re-issue the canonical update of ``signed`` with some signature fields replaced."""
    from pqc_sign import pdf_signer

    info = pdf_signer._read_info(signed)
    prefix = signed[: info.signed_length]
    return prefix + pdf_signer._canonical_update(prefix, dataclasses.replace(info, **changes))


def test_pdf_without_info_dictionary_can_be_signed_and_verified(alice):
    original = _minimal_pdf(info=False)
    assert PdfReader(io.BytesIO(original)).trailer.get("/Info") is None
    assert inspect_pdf_bytes(original) is None
    signed = sign_bytes(original, alice)
    assert verify_bytes(signed, _trusted(alice)).status is Status.VALID


def test_title_of_hand_made_pdf_is_preserved(alice):
    signed = sign_bytes(_minimal_pdf(info=True), alice)
    assert PdfReader(io.BytesIO(signed)).metadata.title == "Hand made"
    assert verify_bytes(signed, _trusted(alice)).status is Status.VALID


def test_missing_startxref_is_refused(alice):
    broken = _minimal_pdf().replace(b"startxref", b"startxrex")
    from pypdf.errors import PdfReadError

    # pypdf refuses a file without startxref while parsing it
    with pytest.raises(PdfReadError, match="startxref"):
        sign_bytes(broken, alice)


def test_unknown_encoding_is_refused(contract, alice):
    with pytest.raises(ValueError, match="encoding must be one of"):
        sign_bytes(contract.read_bytes(), alice, encoding="hex")


def test_signing_without_a_loaded_key_is_refused(contract):
    with UnifiedSigner("ML-DSA-44") as keyless:
        with pytest.raises(RuntimeError, match="no secret key"):
            sign_bytes(contract.read_bytes(), keyless)


@pytest.mark.parametrize("text", ["a(b", "a)b", "a\\b", "tab\there", "café"])
def test_literal_refuses_characters_that_need_escaping(text):
    from pqc_sign import pdf_signer

    with pytest.raises(ValueError):
        pdf_signer._literal(text)


def test_literal_wraps_plain_ascii():
    from pqc_sign import pdf_signer

    assert pdf_signer._literal("ML-DSA-65") == b"(ML-DSA-65)"


def test_sign_pdf_reports_missing_signature_after_write(contract, alice, tmp_path, monkeypatch):
    from pqc_sign import pdf_signer

    monkeypatch.setattr(pdf_signer, "_read_info", lambda data: None)
    with pytest.raises(RuntimeError, match="signature was not found"):
        sign_pdf(contract, tmp_path / "out.pdf", alice)


def test_unknown_algorithm_field_is_invalid(contract, alice):
    forged = _with_info(sign_bytes(contract.read_bytes(), alice), alg="NOPE-9")
    r = verify_bytes(forged, _trusted(alice))
    assert r.status is Status.INVALID_SIGNATURE and "unknown algorithm" in r.detail
    assert r.checks["content_intact"] is False


def test_digest_not_matching_algorithm_is_invalid(contract, alice):
    forged = _with_info(sign_bytes(contract.read_bytes(), alice), digest_alg="sha512")
    r = verify_bytes(forged, _trusted(alice))
    assert r.status is Status.INVALID_SIGNATURE and "does not match ML-DSA-65" in r.detail


def test_key_not_matching_fingerprint_is_invalid(contract, alice):
    forged = _with_info(sign_bytes(contract.read_bytes(), alice), key_fingerprint="0" * 64)
    r = verify_bytes(forged, _trusted(alice))
    assert r.status is Status.INVALID_SIGNATURE and "fingerprint" in r.detail


def test_modified_after_treats_unparseable_signed_prefix_as_modified(contract, alice):
    from pqc_sign import pdf_signer

    signed = sign_bytes(contract.read_bytes(), alice)
    info = pdf_signer._read_info(signed)
    assert pdf_signer._modified_after(signed, info) is False
    assert pdf_signer._modified_after(signed, dataclasses.replace(info, signed_length=7)) is True


def _signed_info(contract, alice, **kw):
    from pqc_sign import pdf_signer

    return pdf_signer._read_info(sign_bytes(contract.read_bytes(), alice, **kw))


def test_trust_pinned_key(contract, alice):
    from pqc_sign import pdf_signer

    info = _signed_info(contract, alice)
    ok, name, why = pdf_signer._trust(info, _trusted(alice), [])
    assert ok and name is None and "pinned" in why


def test_trust_without_certificate_or_pin(contract, alice):
    from pqc_sign import pdf_signer

    ok, name, why = pdf_signer._trust(_signed_info(contract, alice), [], [])
    assert not ok and name is None and "neither pinned nor certified" in why


def test_trust_with_unusable_embedded_certificate(contract, alice):
    from pqc_sign import pdf_signer

    info = dataclasses.replace(_signed_info(contract, alice), certificate=b"garbage")
    ok, name, why = pdf_signer._trust(info, [], [])
    assert not ok and name is None and "certificate is unusable" in why


def _cert_setup(alice):
    from pqc_sign.pki import issue_certificate

    with UnifiedSigner("ML-DSA-44") as ca:
        ca.generate_keypair()
        cert = issue_certificate(ca, "Alice", alice.spec.name, alice.keypair.public_key)
        return cert, [(ca.keypair.algorithm, ca.keypair.public_key)]


def test_trust_certificate_for_another_key(contract, alice):
    from pqc_sign import pdf_signer

    cert, cas = _cert_setup(alice)
    info = dataclasses.replace(
        _signed_info(contract, alice), certificate=cert, key_fingerprint="f" * 64
    )
    ok, _, why = pdf_signer._trust(info, [], cas)
    assert not ok and "different key" in why


def test_trust_certificate_from_unknown_ca(contract, alice):
    from pqc_sign import pdf_signer

    cert, _ = _cert_setup(alice)
    info = dataclasses.replace(_signed_info(contract, alice), certificate=cert)
    ok, name, why = pdf_signer._trust(info, [], [])
    assert not ok and name is None and "untrusted CA" in why


def test_trust_certificate_from_trusted_ca(contract, alice):
    from pqc_sign import pdf_signer

    cert, cas = _cert_setup(alice)
    info = dataclasses.replace(_signed_info(contract, alice), certificate=cert)
    ok, name, why = pdf_signer._trust(info, [], cas)
    assert ok and name == "Alice" and "Alice" in why


def test_attack_resign_on_malformed_signature_fields_still_forges(contract, alice, tmp_path):
    from pqc_sign.pdf_signer import attack_resign

    signed = sign_bytes(contract.read_bytes(), alice)
    broken = _append_update(signed, **{"/PQC_Signature": "***not base64***"})
    assert verify_bytes(broken, _trusted(alice)).status is Status.INVALID_SIGNATURE
    src, dst = tmp_path / "broken.pdf", tmp_path / "forged.pdf"
    src.write_bytes(broken)
    kp = attack_resign(src, dst)
    assert kp.algorithm == "ML-DSA-65"  # no readable signature: the default algorithm
    r = verify_pdf(dst, _trusted(alice))
    assert r.status is Status.UNTRUSTED_SIGNER
