"""Property-based fuzzing of verification, signed-PDF tampering and the file loaders."""

import json
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from pqc_sign.crypto_wrapper import (
    UnifiedSigner,
    load_keypair,
    load_public_key,
    save_keypair,
)
from pqc_sign.fixtures import make_synthetic_pdf
from pqc_sign.pdf_signer import (
    Status,
    _canonical_update,
    _read_info,
    sign_bytes,
    verify_bytes,
)
from pqc_sign.pki import load_certificate, read_certificate_file

# One representative per backend kind keeps the runtime low.
REPRESENTATIVES = [
    "RSA-2048",
    "ECDSA-P256",
    "ML-DSA-44",
    "SLH-DSA-SHA2-128f",
    "Hybrid-ECDSA-P256+ML-DSA-44",
    "Composite-ML-DSA-65-ECDSA-P256",
]
MAX_EXAMPLES = 300
fuzz = settings(max_examples=MAX_EXAMPLES, suppress_health_check=[HealthCheck.too_slow])


@pytest.fixture(scope="module")
def signers():
    made = {}
    for name in REPRESENTATIVES:
        s = UnifiedSigner(name)
        s.generate_keypair()
        made[name] = (s, s.sign(b"fuzz message"))
    yield made
    for s, _ in made.values():
        s.close()


# Includes values of the right size for each family as well as non-bytes inputs.
blobs = st.one_of(
    st.binary(max_size=200),
    st.binary(min_size=32, max_size=64),
    st.binary(min_size=1312, max_size=1312),
    st.binary(min_size=2420, max_size=2420),
    st.none(),
    st.text(max_size=8),
    st.integers(),
)


@pytest.mark.parametrize("name", REPRESENTATIVES)
@fuzz
@given(data=st.data())
def test_verify_never_raises_on_arbitrary_bytes(name, signers, data):
    signer, good_sig = signers[name]
    good_pk = signer.keypair.public_key
    message = data.draw(st.binary(max_size=64))
    sig = data.draw(st.one_of(blobs, st.just(good_sig)))
    pk = data.draw(st.one_of(blobs, st.just(good_pk)))
    result = signer.verify(message, sig, pk)
    assert isinstance(result, bool)
    if sig is not good_sig or pk is not good_pk:
        # the valid signature is over b"fuzz message"; anything else must not verify
        assert not result or (sig == good_sig and pk == good_pk and message == b"fuzz message")


@pytest.fixture(scope="module")
def signed_pdfs(tmp_path_factory):
    path = make_synthetic_pdf(tmp_path_factory.mktemp("fuzzpdf") / "doc.pdf", 20 * 1024)
    original = path.read_bytes()
    out = {}
    with UnifiedSigner("ML-DSA-44") as s:
        s.generate_keypair()
        trusted = [(s.keypair.algorithm, s.keypair.public_key)]
        for enc in ("base64", "binary"):
            signed = sign_bytes(original, s, encoding=enc)
            assert verify_bytes(signed, trusted).status is Status.VALID
            out[enc] = (original, signed, trusted)
    return out


@pytest.mark.parametrize("encoding", ["base64", "binary"])
@fuzz
@given(data=st.data())
def test_mutated_signed_pdf_is_never_valid(encoding, signed_pdfs, data):
    _, signed, trusted = signed_pdfs[encoding]
    kind = data.draw(st.sampled_from(["flip", "truncate", "append"]))
    if kind == "flip":
        offset = data.draw(st.integers(0, len(signed) - 1))
        new = data.draw(st.integers(0, 255))
        assume(new != signed[offset])
        mutated = signed[:offset] + bytes([new]) + signed[offset + 1 :]
    elif kind == "truncate":
        mutated = signed[: data.draw(st.integers(0, len(signed) - 1))]
    else:
        extra = data.draw(st.binary(min_size=1, max_size=64))
        mutated = signed + extra
    assert verify_bytes(mutated, trusted).status is not Status.VALID


@pytest.mark.parametrize("encoding", ["base64", "binary"])
def test_canonical_update_rebuild_is_deterministic(encoding, signed_pdfs):
    original, signed, _ = signed_pdfs[encoding]
    info = _read_info(signed)
    assert info is not None
    first = _canonical_update(original, info)
    assert first == _canonical_update(original, info)
    assert first == signed[len(original) :]


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=12),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c, max_size=4),
    max_leaves=10,
)


@pytest.fixture(scope="module")
def valid_docs():
    """A valid key pair file pair and certificate, as JSON documents to mutate."""
    from pqc_sign.pki import issue_certificate

    with tempfile.TemporaryDirectory() as d, UnifiedSigner("ECDSA-P256") as s:
        kp = s.generate_keypair()
        pub, key = save_keypair(Path(d) / "k", kp)
        cert = issue_certificate(s, "Fuzz", kp.algorithm, kp.public_key, days=1)
        yield json.loads(pub.read_text()), json.loads(key.read_text()), json.loads(cert)


def _mutate(doc, data):
    """Replace one top-level field, or one field of ``tbs``, by an arbitrary JSON value."""
    doc = json.loads(json.dumps(doc))
    target = doc["tbs"] if "tbs" in doc and data.draw(st.booleans()) else doc
    key = data.draw(st.sampled_from(sorted(target)))
    if data.draw(st.booleans()):
        del target[key]
    else:
        target[key] = data.draw(json_values)
    return doc


def _expect_clean(loader, raw: bytes, suffix: str):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / f"x{suffix}"
        path.write_bytes(raw)
        try:
            loader(path)
        except ValueError:
            pass


@fuzz
@given(raw=st.one_of(st.binary(max_size=200), json_values.map(lambda v: json.dumps(v).encode())))
def test_key_and_certificate_loaders_reject_garbage_cleanly(raw):
    for loader in (load_public_key, load_keypair, read_certificate_file):
        _expect_clean(loader, raw, ".json")
    try:
        load_certificate(raw)
    except ValueError:
        pass


@fuzz
@given(data=st.data())
def test_loaders_reject_structurally_mutated_documents_cleanly(valid_docs, data):
    pub, key, cert = valid_docs
    for doc, loader in ((pub, load_public_key), (key, load_keypair), (cert, read_certificate_file)):
        mutated = _mutate(doc, data)
        _expect_clean(loader, json.dumps(mutated).encode(), ".json")
