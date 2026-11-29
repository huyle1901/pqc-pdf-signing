import os

import pytest

from pqc_sign.algorithms import ALGORITHMS
from pqc_sign.crypto_wrapper import (
    HYBRID_LABEL,
    KeyPair,
    UnifiedSigner,
    fingerprint,
    load_keypair,
    load_public_key,
    pack_parts,
    save_keypair,
    save_public_key,
    short_fingerprint,
    unpack_parts,
)

MSG = b"hop dong mua ban - 1,000,000 VND"
NAMES = [a.name for a in ALGORITHMS]
# SLH-DSA "s" variants are slow to sign (~0.1-1 s); keep them but avoid redundant work.


def _flip(data: bytes, index: int = 0) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


@pytest.fixture(scope="module", params=NAMES)
def signed(request):
    with UnifiedSigner(request.param) as s:
        kp = s.generate_keypair()
        sig = s.sign(MSG)
        yield request.param, s, kp, sig


def test_roundtrip(signed):
    _, s, kp, sig = signed
    assert s.verify(MSG, sig, kp.public_key) is True


def test_flipped_message_bit_fails(signed):
    _, s, kp, sig = signed
    assert s.verify(_flip(MSG), sig, kp.public_key) is False


def test_flipped_signature_bit_fails(signed):
    _, s, kp, sig = signed
    assert s.verify(MSG, _flip(sig, len(sig) // 2), kp.public_key) is False


def test_other_keypair_fails(signed):
    name, _, _, sig = signed
    with UnifiedSigner(name) as other:
        other_kp = other.generate_keypair()
        assert other.verify(MSG, sig, other_kp.public_key) is False


def test_verify_garbage_returns_false(signed):
    _, s, kp, sig = signed
    assert s.verify(MSG, b"", kp.public_key) is False
    assert s.verify(MSG, sig[:-5], kp.public_key) is False
    assert s.verify(MSG, sig, b"\x00garbage") is False
    assert s.verify(MSG, sig, b"") is False


def test_keypair_records_algorithm(signed):
    name, _, kp, _ = signed
    assert kp.algorithm == name


def test_sign_without_key_raises():
    with UnifiedSigner("ML-DSA-44") as s, pytest.raises(RuntimeError, match="no secret key"):
        s.sign(MSG)
    with UnifiedSigner("ECDSA-P256") as s, pytest.raises(RuntimeError, match="no secret key"):
        s.sign(MSG)


def test_reloaded_keypair_signs_verifiable():
    for name in ("RSA-2048", "ECDSA-P384", "ML-DSA-87", "Hybrid-ECDSA-P256+ML-DSA-44"):
        with UnifiedSigner(name) as a:
            kp = a.generate_keypair()
        with UnifiedSigner(name) as b:
            b.load_keypair(kp)
            sig = b.sign(MSG)
        with UnifiedSigner(name) as c:
            assert c.verify(MSG, sig, kp.public_key)


def test_mldsa65_sizes():
    with UnifiedSigner("ML-DSA-65") as s:
        assert s.sizes() == {"pk_bytes": 1952, "sk_bytes": 4032, "sig_bytes": 3309}


def test_classical_sizes_use_der_encodings():
    with UnifiedSigner("RSA-2048") as s:
        sizes = s.sizes()
    assert sizes["pk_bytes"] == 294 and sizes["sig_bytes"] == 256


def test_ecdsa_der_signature_length_varies_up_to_72():
    # DER INTEGERs drop leading zero bytes, so lengths vary (mostly 70-72, sometimes shorter)
    with UnifiedSigner("ECDSA-P256") as s:
        s.generate_keypair()
        lengths = {len(s.sign(os.urandom(16))) for _ in range(300)}
    assert max(lengths) <= 72 and min(lengths) >= 64 and len(lengths) >= 2


@pytest.mark.parametrize(("name", "bound"), [("ECDSA-P256", 72), ("ECDSA-P384", 104)])
def test_ecdsa_nominal_signature_size_is_the_der_upper_bound(name, bound):
    # The reported size must not depend on one random signature (DER length varies).
    with UnifiedSigner(name) as s:
        reported = {s.sizes()["sig_bytes"] for _ in range(20)}
    assert reported == {bound}


def test_unknown_algorithm():
    with pytest.raises(KeyError):
        UnifiedSigner("DSA-1024")


# ---------- hybrid ----------


def test_pack_unpack_roundtrip_and_strictness():
    assert unpack_parts(pack_parts(b"ab", b"", b"xyz"), 3) == (b"ab", b"", b"xyz")
    with pytest.raises(ValueError):
        unpack_parts(pack_parts(b"ab") + b"\x00", 1)  # trailing bytes
    with pytest.raises(ValueError):
        unpack_parts(pack_parts(b"ab", b"cd")[:-1], 2)  # truncated
    with pytest.raises(ValueError):
        unpack_parts(pack_parts(b"ab"), 2)  # too few parts


def _hybrid_pair():
    s = UnifiedSigner("Hybrid-ECDSA-P256+ML-DSA-44")
    kp = s.generate_keypair()
    return s, kp


def test_hybrid_rejects_when_only_one_component_valid():
    s, kp = _hybrid_pair()
    good_ml, good_ec = unpack_parts(s.sign(MSG), 2)
    bad_ml, bad_ec = unpack_parts(s.sign(b"other message"), 2)
    assert s.verify(MSG, pack_parts(good_ml, good_ec), kp.public_key)
    assert not s.verify(MSG, pack_parts(good_ml, bad_ec), kp.public_key)
    assert not s.verify(MSG, pack_parts(bad_ml, good_ec), kp.public_key)
    s.close()


def test_hybrid_rejects_trailing_bytes():
    s, kp = _hybrid_pair()
    assert not s.verify(MSG, s.sign(MSG) + b"\x00", kp.public_key)
    s.close()


def test_hybrid_component_signs_domain_separated_message():
    s, kp = _hybrid_pair()
    ml_sig, _ = unpack_parts(s.sign(MSG), 2)
    ml_pk, _ = unpack_parts(kp.public_key, 2)
    with UnifiedSigner("ML-DSA-44") as raw:
        assert not raw.verify(MSG, ml_sig, ml_pk)
        assert raw.verify(HYBRID_LABEL + MSG, ml_sig, ml_pk)
    s.close()


# ---------- key files ----------


def test_fingerprint_binds_algorithm():
    assert fingerprint("ML-DSA-44", b"k") != fingerprint("ML-DSA-65", b"k")
    fp = fingerprint("ML-DSA-44", b"k")
    assert len(fp) == 64 and short_fingerprint(fp) == f"{fp[0:4]}:{fp[4:8]}:{fp[8:12]}:{fp[12:16]}"


def test_public_key_file_roundtrip(tmp_path):
    with UnifiedSigner("ML-DSA-65") as s:
        kp = s.generate_keypair()
    save_public_key(tmp_path / "a.pub.json", kp.algorithm, kp.public_key)
    assert load_public_key(tmp_path / "a.pub.json") == ("ML-DSA-65", kp.public_key)


def test_tampered_public_key_file_rejected(tmp_path):
    p = tmp_path / "a.pub.json"
    save_public_key(p, "ML-DSA-44", b"\x01" * 1312)
    p.write_text(p.read_text().replace('"ML-DSA-44"', '"ML-DSA-65"'))
    with pytest.raises(ValueError, match="fingerprint"):
        load_public_key(p)


def test_key_file_naming_an_unknown_algorithm_rejected_with_a_value_error(tmp_path):
    p = tmp_path / "a.pub.json"
    save_public_key(p, "ML-DSA-44", b"\x01" * 1312)
    p.write_text(p.read_text().replace('"ML-DSA-44"', '"NOPE-1"'))
    with pytest.raises(ValueError, match="NOPE-1"):
        load_public_key(p)


def test_save_keypair_files_and_mode(tmp_path):
    with UnifiedSigner("ECDSA-P256") as s:
        kp = s.generate_keypair()
    pub, key = save_keypair(tmp_path / "alice", kp)
    assert pub.name == "alice.pub.json" and key.name == "alice.key.json"
    assert (key.stat().st_mode & 0o777) == 0o600
    assert load_keypair(key) == kp
    assert load_public_key(pub) == (kp.algorithm, kp.public_key)


def test_loading_wrong_algorithm_key_rejected():
    with UnifiedSigner("ML-DSA-44") as s:
        kp = s.generate_keypair()
    with UnifiedSigner("ML-DSA-65") as other, pytest.raises(ValueError, match="ML-DSA-44"):
        other.load_keypair(kp)


def test_keypair_is_frozen():
    kp = KeyPair("ML-DSA-44", b"p", b"s")
    with pytest.raises(AttributeError):
        kp.algorithm = "x"


@pytest.mark.parametrize(
    "name", ["RSA-2048", "ECDSA-P256", "ML-DSA-44", "Hybrid-ECDSA-P256+ML-DSA-44"]
)
def test_generate_native_loads_a_usable_key_without_serialising(name):
    with UnifiedSigner(name) as s:
        assert s.generate_native() is None
        sig = s.sign(MSG)
        assert sig
        kp = s.generate_keypair()  # serialised pair still available afterwards
        assert s.verify(MSG, s.sign(MSG), kp.public_key)


def test_signer_name_is_the_registry_name():
    with UnifiedSigner("ML-DSA-44") as s:
        assert s.name == "ML-DSA-44"


@pytest.mark.parametrize("name", ["Hybrid-ECDSA-P256+ML-DSA-44", "Composite-ML-DSA-65-ECDSA-P256"])
def test_ecdsa_combining_schemes_report_deterministic_bounds(name):
    with UnifiedSigner(name) as s:
        kp = s.generate_keypair()
        sizes = s.sizes()
        sig = s.sign(b"x")
        assert s.sizes() == sizes
    assert sizes["pk_bytes"] == len(kp.public_key) and sizes["sk_bytes"] == len(kp.secret_key)
    assert len(sig) <= sizes["sig_bytes"] and sizes["sig_bytes"] - len(sig) <= 8
