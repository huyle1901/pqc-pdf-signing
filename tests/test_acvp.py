"""NIST ACVP sigVer known-answer tests for ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

Vectors come from usnistgov/ACVP-Server (see the fixture header and
``scripts/extract_acvp_vectors.py``). Every equal-length vector is verified through
``OqsBackend`` with the vector's own context; the expected result is ACVP's ``testPassed``.
"""

import gzip
import json
from pathlib import Path

import pytest

from pqc_sign import backends
from pqc_sign.algorithms import ALGORITHMS, get_algorithm
from pqc_sign.backends.oqs import OqsBackend
from pqc_sign.crypto_wrapper import UnifiedSigner

VECTORS = Path(__file__).parent / "vectors"


def _load(name: str) -> dict:
    with gzip.open(VECTORS / name, "rt") as f:
        return json.load(f)


MLDSA = _load("acvp_mldsa_sigver.json.gz")
SLHDSA = _load("acvp_slhdsa_sigver.json.gz")
ALL = MLDSA["vectors"] + SLHDSA["vectors"]


def _id(v: dict) -> str:
    return f"{v['algorithm']}-tc{v['tcId']}"


def _ids(vectors: list[dict]) -> list[str]:
    return [_id(v) for v in vectors]


def _bytes(v: dict, key: str) -> bytes:
    return bytes.fromhex(v[key])


@pytest.fixture(scope="module")
def backend_for():
    cache: dict[str, backends.Backend] = {}

    def get(name: str) -> backends.Backend:
        if name not in cache:
            cache[name] = backends.create(get_algorithm(name))
        return cache[name]

    yield get
    for b in cache.values():
        b.close()


def _check_vector(v: dict, backend_for) -> None:
    name = v["algorithm"]
    backend = backend_for(name)
    pk, sig = _bytes(v, "pk"), _bytes(v, "signature")
    pk_len, _, sig_len = backend.nominal_sizes()
    wrong_length = len(pk) != pk_len or len(sig) != sig_len
    assert backend.well_formed(sig, pk) is not wrong_length, (
        "the length layer must reject exactly the wrong-length inputs"
    )
    if wrong_length:
        # liboqs 0.16.0 SLH-DSA reads out of bounds on short signatures (GHSA-4v62-6gqr-8xw7),
        # so a wrongly sized input must never reach it. NIST marks exactly these vectors as
        # "invalid signature - too small/too large"; every equal-length vector goes to our backend.
        assert not v["testPassed"]
        assert v["reason"].startswith("invalid signature - too"), v["reason"]
        return
    # equal-length vectors go through our own path with the vector's context
    ours = OqsBackend(get_algorithm(name), context=_bytes(v, "context"))
    try:
        assert ours.well_formed(sig, pk)
        got = ours.verify_unchecked(_bytes(v, "message"), sig, pk)
    finally:
        ours.close()
    assert got is v["testPassed"], v["reason"]


@pytest.mark.parametrize("v", MLDSA["vectors"], ids=_ids(MLDSA["vectors"]))
def test_mldsa_acvp_sigver(v, backend_for):
    _check_vector(v, backend_for)


@pytest.mark.parametrize("v", SLHDSA["vectors"], ids=_ids(SLHDSA["vectors"]))
def test_slhdsa_acvp_sigver(v, backend_for):
    _check_vector(v, backend_for)


@pytest.mark.parametrize("v", [v for v in ALL if v["testPassed"]], ids=_id)
def test_valid_vectors_are_well_formed(v, backend_for):
    """The exact-length layer never rejects a conformant input."""
    assert backend_for(v["algorithm"]).well_formed(_bytes(v, "signature"), _bytes(v, "pk"))


_EMPTY_CTX_VALID = [v for v in ALL if v["testPassed"] and not v["context"]]


@pytest.mark.skipif(not _EMPTY_CTX_VALID, reason="ACVP has no valid empty-context vector here")
@pytest.mark.parametrize("v", _EMPTY_CTX_VALID, ids=_ids(_EMPTY_CTX_VALID))
def test_valid_empty_context_vectors_pass_unified_signer(v):
    with UnifiedSigner(v["algorithm"]) as signer:
        assert signer.verify(_bytes(v, "message"), _bytes(v, "signature"), _bytes(v, "pk"))


@pytest.mark.parametrize(
    ("fixture", "names"),
    [
        (MLDSA, [a.name for a in ALGORITHMS if a.family == "ml-dsa"]),
        (SLHDSA, [a.name for a in ALGORITHMS if a.family == "slh-dsa"]),
    ],
    ids=["ml-dsa", "slh-dsa"],
)
def test_fixture_header_and_coverage(fixture, names):
    header = fixture["header"]
    assert header["source"].startswith("https://raw.githubusercontent.com/usnistgov/ACVP-Server/")
    assert header["retrieved"] == "2026-11-29"
    assert header["selection"]
    for name in names:
        cases = [v for v in fixture["vectors"] if v["algorithm"] == name]
        assert any(v["testPassed"] for v in cases), f"{name}: no valid vector"
        # ACVP has a single SHA2-256 pre-hash vector for SLH-DSA-SHA2-128f (a valid one).
        if not name.startswith("HashSLH-DSA"):
            assert any(not v["testPassed"] for v in cases), f"{name}: no invalid vector"
    assert {v["algorithm"] for v in fixture["vectors"]} == set(names)


def test_slhdsa_fixture_covers_every_invalid_reason():
    reasons = {v["reason"] for v in SLHDSA["vectors"] if not v["testPassed"]}
    for needed in ("too small", "too large", "R", "SIGFORS", "SIGHT", "modified message"):
        assert any(needed in r for r in reasons), needed
