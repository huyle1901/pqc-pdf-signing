"""RFC 10073 composite ML-DSA-65 + ECDSA-P256 (id-MLDSA65-ECDSA-P256-SHA512)."""

import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

from pqc_sign.algorithms import ALGORITHMS, core_algorithms, get_algorithm
from pqc_sign.backends import composite
from pqc_sign.backends.composite import CompositeBackend
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf
from pqc_sign.pdf_signer import Status, sign_bytes, verify_bytes

NAME = "Composite-ML-DSA-65-ECDSA-P256"
VECTOR = json.loads(
    (Path(__file__).parent / "vectors" / "rfc10073_mldsa65_ecdsa_p256.json").read_text()
)


def _vec(key: str) -> bytes:
    return bytes.fromhex(VECTOR[key])


def _verify(pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """Verify through the backend's own layers (``UnifiedSigner.verify`` minus the map)."""
    backend = CompositeBackend(get_algorithm(NAME), ctx=ctx)
    try:
        return backend.well_formed(sig, pk) and backend.verify_unchecked(message, sig, pk)
    except InvalidSignature:  # the ECDSA component signals a mismatch by raising
        return False
    finally:
        backend.close()


def test_message_representative_matches_rfc_example():
    expected = bytes.fromhex(
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323"
        "5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
        "0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c"
        "3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85"
        "4c342f903533"
    )
    got = composite.message_representative(
        bytes.fromhex("00010203040506070809"), bytes.fromhex("0813061205162623")
    )
    assert got == expected


def test_message_representative_rejects_long_context():
    composite.message_representative(b"m", b"x" * 255)
    with pytest.raises(ValueError):
        composite.message_representative(b"m", b"x" * 256)


def test_rfc_vector_verifies():
    assert _verify(_vec("pk"), _vec("message"), _vec("s")) is True
    with UnifiedSigner(NAME) as signer:  # the public boundary agrees
        assert signer.verify(_vec("message"), _vec("s"), _vec("pk")) is True


def test_rfc_sizes_are_derived_from_the_ml_dsa_component():
    backend = CompositeBackend(get_algorithm(NAME))
    try:
        assert backend._ml_pk_len == 1952
        assert backend._ml_sig_len == 3309
    finally:
        backend.close()


def test_context_longer_than_255_bytes_is_rejected_at_construction():
    CompositeBackend(get_algorithm(NAME), ctx=b"x" * 255).close()
    with pytest.raises(ValueError):
        CompositeBackend(get_algorithm(NAME), ctx=b"x" * 256)


def test_rfc_vector_with_context_verifies():
    pk, m, s, ctx = _vec("pk"), _vec("message"), _vec("sWithContext"), _vec("ctx")
    assert _verify(pk, m, s, ctx) is True
    assert _verify(pk, m, s) is False  # wrong (empty) context
    assert _verify(pk, m + b"x", s, ctx) is False


def test_roundtrip():
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        sig = s.sign(b"hello")
        assert len(kp.public_key) == 1952 + 65
        assert 3309 < len(sig) <= 3309 + 72
        assert s.verify(b"hello", sig, kp.public_key) is True
        assert s.verify(b"hellp", sig, kp.public_key) is False
        assert _verify(kp.public_key, b"hello", sig) is True


def test_roundtrip_via_key_file(tmp_path):
    from pqc_sign.crypto_wrapper import load_keypair, save_keypair

    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
    prefix = tmp_path / "k"
    save_keypair(prefix, kp)
    assert load_keypair(tmp_path / "k.key.json") == kp


def test_rejects_mixed_components():
    with UnifiedSigner(NAME) as a, UnifiedSigner(NAME) as b:
        ka, kb = a.generate_keypair(), b.generate_keypair()
        sa, sb = a.sign(b"m"), b.sign(b"m")
        assert a.verify(b"m", sa, ka.public_key) is True
        # ML-DSA half from A with ECDSA half from B, and vice versa
        assert a.verify(b"m", sa[:3309] + sb[3309:], ka.public_key) is False
        assert a.verify(b"m", sb[:3309] + sa[3309:], ka.public_key) is False
        # right signature, public key with the other signer's ECDSA point
        mixed_pk = ka.public_key[:1952] + kb.public_key[1952:]
        assert a.verify(b"m", sa, mixed_pk) is False


def test_rejects_wrong_label():
    """A signature over M' built with a different Label (or no Prefix) must not verify."""
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        wrong = bytearray(composite.message_representative(b"m"))
        wrong[32] ^= 1  # first Label byte
        sig = s._backend._sign_representative(bytes(wrong))
        assert s.verify(b"m", sig, kp.public_key) is False
        good = s._backend._sign_representative(composite.message_representative(b"m"))
        assert s.verify(b"m", good, kp.public_key) is True


def test_rejects_bad_lengths():
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        sig = s.sign(b"m")
        pk = kp.public_key
        assert s.verify(b"m", sig[:3309], pk) is False
        assert s.verify(b"m", sig + b"\x00" * 80, pk) is False
        assert s.verify(b"m", b"", pk) is False
        assert s.verify(b"m", sig, pk[:-1]) is False
        assert s.verify(b"m", sig, pk + b"\x00") is False
        bad_point = pk[:1952] + b"\x02" + pk[1953:]
        assert s.verify(b"m", sig, bad_point) is False
        off_curve = pk[:1952] + b"\x04" + b"\x01" * 64
        assert s.verify(b"m", sig, off_curve) is False
        assert s.verify(b"m", None, pk) is False


def test_registry_now_17_algorithms_16_core():
    assert len(ALGORITHMS) == 17
    assert len(core_algorithms()) == 16
    spec = get_algorithm(NAME)
    assert (spec.family, spec.nist_level, spec.digest_alg, spec.core) == (
        "hybrid",
        3,
        "sha384",
        True,
    )
    assert spec.kind == "composite"
    assert get_algorithm("Hybrid-ECDSA-P256+ML-DSA-44").kind == "hybrid"


def test_pdf_sign_verify_with_composite(tmp_path):
    original = make_contract_pdf(tmp_path / "contract.pdf").read_bytes()
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        signed = sign_bytes(original, s)
    trusted = [(NAME, kp.public_key)]
    assert verify_bytes(signed, trusted).status is Status.VALID
    flipped = bytearray(signed)
    flipped[100] ^= 1
    assert verify_bytes(bytes(flipped), trusted).status is not Status.VALID


def test_rejects_halves_signed_over_different_messages():
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        b = s._backend
        rep_a = composite.message_representative(b"A")
        rep_b = composite.message_representative(b"B")
        sig = b._ml.sign(rep_a) + b._ec.sign(rep_b)
        assert s.verify(b"A", sig, kp.public_key) is False
        assert s.verify(b"B", sig, kp.public_key) is False


def test_rejects_simplified_hybrid_pair():
    with UnifiedSigner("Hybrid-ECDSA-P256+ML-DSA-44") as h:
        hk = h.generate_keypair()
        hsig = h.sign(b"m")
    with UnifiedSigner(NAME) as s:
        assert s.verify(b"m", hsig, hk.public_key) is False
    assert _verify(hk.public_key, b"m", hsig) is False


def test_verify_parses_public_key_once(monkeypatch):
    calls = []
    real = composite._point_to_spki
    monkeypatch.setattr(composite, "_point_to_spki", lambda p: calls.append(p) or real(p))
    with UnifiedSigner(NAME) as s:
        kp = s.generate_keypair()
        sig = s.sign(b"m")
        for _ in range(3):
            assert s.verify(b"m", sig, kp.public_key) is True
    assert len(calls) == 1
