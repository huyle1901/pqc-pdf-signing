"""Backend package: one validation boundary (``well_formed``) in front of liboqs."""

import base64
import dataclasses

import pytest

from pqc_sign.algorithms import ALGORITHMS, get_algorithm
from pqc_sign.backends import pack_parts, unpack_parts
from pqc_sign.backends.oqs import OqsBackend
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf
from pqc_sign.pdf_signer import (
    Status,
    _canonical_update,
    _read_info,
    sign_bytes,
    verify_bytes,
)

SLH_DSA = [a.name for a in ALGORITHMS if a.family == "slh-dsa"]
ML_DSA = [a.name for a in ALGORITHMS if a.family == "ml-dsa"]


@pytest.fixture()
def liboqs_verify_forbidden(monkeypatch):
    def boom(self, *args, **kwargs):
        raise AssertionError("liboqs verify must not be reached with a malformed input")

    monkeypatch.setattr(OqsBackend, "verify_unchecked", boom)


@pytest.mark.parametrize("name", SLH_DSA)
def test_slh_dsa_short_signatures_never_reach_liboqs(name, liboqs_verify_forbidden):
    with UnifiedSigner(name) as s:
        kp = s.generate_keypair()
        _, _, sig_len = s._backend.nominal_sizes()
        bad_lengths = [*range(0, 33), sig_len - 1, sig_len + 1]
        for n in bad_lengths:
            assert s.verify(b"msg", b"\x00" * n, kp.public_key) is False


@pytest.mark.parametrize("name", ML_DSA)
def test_mldsa_exact_lengths(name):
    with UnifiedSigner(name) as s:
        kp = s.generate_keypair()
        sig = s.sign(b"msg")
        assert s.verify(b"msg", sig, kp.public_key) is True
        assert s.verify(b"msg", sig[:-1], kp.public_key) is False
        assert s.verify(b"msg", sig + b"\x00", kp.public_key) is False
        assert s.verify(b"msg", b"", kp.public_key) is False


@pytest.mark.parametrize("name", ["ML-DSA-44", "SLH-DSA-SHA2-128f"])
def test_wrong_public_key_length_rejected(name, liboqs_verify_forbidden):
    with UnifiedSigner(name) as s:
        kp = s.generate_keypair()
        sig_len = s._backend.nominal_sizes()[2]
        sig = b"\x01" * sig_len
        assert s.verify(b"msg", sig, kp.public_key[:-1]) is False
        assert s.verify(b"msg", sig, kp.public_key + b"\x00") is False
        assert s.verify(b"msg", sig, b"") is False


def test_crafted_short_signature_pdf_is_invalid(tmp_path, monkeypatch):
    pdf = make_contract_pdf(tmp_path / "c.pdf").read_bytes()
    with UnifiedSigner("SLH-DSA-SHA2-128f") as s:
        s.generate_keypair()
        signed = sign_bytes(pdf, s)
        trusted = [(s.keypair.algorithm, s.keypair.public_key)]
    info = _read_info(signed)
    crafted = dataclasses.replace(info, signature=b"\x00" * 8)
    forged = pdf + _canonical_update(pdf, crafted)
    assert base64.b64encode(b"\x00" * 8) in forged

    def boom(self, *args, **kwargs):
        raise AssertionError("liboqs verify must not be reached with a malformed input")

    monkeypatch.setattr(OqsBackend, "verify_unchecked", boom)
    result = verify_bytes(forged, trusted)
    assert result.status is Status.INVALID_SIGNATURE


@pytest.mark.parametrize("spec", ALGORITHMS, ids=lambda a: a.name)
def test_backend_kind_mapping(spec):
    expected = {
        "classical": "classical",
        "ml-dsa": "liboqs",
        "slh-dsa": "liboqs",
        "hybrid": "hybrid",
    }[spec.family]
    if spec.backend_id.startswith("composite:"):
        expected = "composite"
    assert spec.kind == expected


def test_composite_kind_from_backend_id():
    spec = dataclasses.replace(get_algorithm("ML-DSA-44"), backend_id="composite:ML-DSA-44-X")
    assert spec.kind == "composite"


def test_verify_never_raises_on_non_bytes_input(liboqs_verify_forbidden):
    for name in ("ML-DSA-44", "ECDSA-P256", "Hybrid-ECDSA-P256+ML-DSA-44"):
        with UnifiedSigner(name) as s:
            kp = s.generate_keypair()
            sig = s.sign(b"msg")
            assert s.verify(b"msg", None, kp.public_key) is False
            assert s.verify(b"msg", sig, None) is False
            assert s.verify(b"msg", "text", kp.public_key) is False


def test_hybrid_component_lengths_never_reach_liboqs(monkeypatch):
    with UnifiedSigner("Hybrid-ECDSA-P256+ML-DSA-44") as s:
        kp = s.generate_keypair()
        sig = s.sign(b"msg")
        assert s.verify(b"msg", sig, kp.public_key) is True
        ml_sig, ec_sig = unpack_parts(sig, 2)
        ml_pk, ec_pk = unpack_parts(kp.public_key, 2)

        def boom(self, *args, **kwargs):
            raise AssertionError("liboqs verify must not be reached with a malformed input")

        monkeypatch.setattr(OqsBackend, "verify_unchecked", boom)
        assert s.verify(b"msg", pack_parts(ml_sig[:-1], ec_sig), kp.public_key) is False
        assert s.verify(b"msg", sig, pack_parts(ml_pk[:-1], ec_pk)) is False
        assert s.verify(b"msg", sig, pack_parts(ml_pk + b"\x00", ec_pk)) is False


# ----------------------------------------------------------- registry/factory error branches


def test_spec_with_unknown_family_has_no_kind():
    spec = dataclasses.replace(get_algorithm("ML-DSA-44"), family="lattice-magic")
    with pytest.raises(ValueError, match="unknown algorithm family"):
        _ = spec.kind


def test_create_rejects_unknown_kind():
    from types import SimpleNamespace

    from pqc_sign.backends import create

    with pytest.raises(ValueError, match="no backend for mystery"):
        create(SimpleNamespace(kind="mystery", name="X"))


@pytest.mark.parametrize(
    "name",
    ["RSA-2048", "ECDSA-P256", "ML-DSA-65", "Hybrid-ECDSA-P256+ML-DSA-44"]
    + ["Composite-ML-DSA-65-ECDSA-P256"],
)
def test_create_returns_backend_for_every_kind(name):
    from pqc_sign.backends import create
    from pqc_sign.backends.classical import ClassicalBackend
    from pqc_sign.backends.composite import CompositeBackend
    from pqc_sign.backends.hybrid import HybridBackend

    expected = {
        "classical": ClassicalBackend,
        "liboqs": OqsBackend,
        "hybrid": HybridBackend,
        "composite": CompositeBackend,
    }
    spec = get_algorithm(name)
    backend = create(spec)
    assert type(backend) is expected[spec.kind]
    assert backend.spec == spec


def _classical_keys(name):
    with UnifiedSigner(name) as s:
        kp = s.generate_keypair()
    return kp.public_key, kp.secret_key


def test_classical_load_rejects_garbage_secret_key():
    from pqc_sign.backends import create

    backend = create(get_algorithm("ECDSA-P256"))
    with pytest.raises(ValueError, match="not a valid ECDSA-P256 secret key"):
        backend.load(b"", b"not DER")


def test_classical_load_rejects_secret_key_of_other_type():
    from pqc_sign.backends import create

    _, rsa_sk = _classical_keys("RSA-2048")
    with pytest.raises(ValueError, match="does not match ECDSA-P256"):
        create(get_algorithm("ECDSA-P256")).load(b"", rsa_sk)
    _, ec_sk = _classical_keys("ECDSA-P256")
    with pytest.raises(ValueError, match="does not match RSA-2048"):
        create(get_algorithm("RSA-2048")).load(b"", ec_sk)


@pytest.mark.parametrize(
    ("verifier", "key_from", "message"),
    [
        ("RSA-2048", "ECDSA-P256", "public key type mismatch"),
        ("ECDSA-P256", "RSA-2048", "public key type mismatch"),
        ("RSA-2048", "RSA-3072", "RSA key size mismatch"),
        ("ECDSA-P256", "ECDSA-P384", "curve mismatch"),
    ],
)
def test_classical_public_key_of_wrong_type_is_refused(verifier, key_from, message):
    from pqc_sign.backends import create

    foreign_pk, _ = _classical_keys(key_from)
    with pytest.raises(ValueError, match=message):
        create(get_algorithm(verifier)).verify_unchecked(b"m", b"s", foreign_pk)
    # at the public API the same input is a clean False, never an exception
    with UnifiedSigner(verifier) as s:
        assert s.verify(b"m", b"\x01" * 64, foreign_pk) is False


def test_composite_generate_native_makes_signing_key_usable():
    with UnifiedSigner("Composite-ML-DSA-65-ECDSA-P256") as s:
        assert s.generate_native() is None
        kp = s.generate_keypair()
        assert s.verify(b"native", s.sign(b"native"), kp.public_key)
