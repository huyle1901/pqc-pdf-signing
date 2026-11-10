"""Bad inputs must give a one-line error and exit code 1 — never a traceback (review I3)."""

import json

import pytest

from pqc_sign.cli import main
from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner, load_keypair, save_keypair


def _run(capsys, *argv):
    code = main([str(a) for a in argv])
    out = capsys.readouterr()
    assert "Traceback" not in out.err + out.out
    return code, out


@pytest.fixture()
def keys(tmp_path, capsys):
    _run(capsys, "keygen", "--alg", "ML-DSA-44", "--out", tmp_path / "k")
    return tmp_path / "k.pub.json", tmp_path / "k.key.json"


@pytest.mark.parametrize("content", [b"", b"hello, not a pdf", b"%PDF-1.4\njunk"])
def test_sign_non_pdf(tmp_path, capsys, keys, content):
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(content)
    code, out = _run(capsys, "sign", bad, "--key", keys[1], "--out", tmp_path / "s.pdf")
    assert code == 1 and out.err.startswith("error:")


@pytest.mark.parametrize("content", [b"", b"garbage"])
def test_inspect_and_attack_on_non_pdf(tmp_path, capsys, content):
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(content)
    assert _run(capsys, "inspect", bad)[0] == 1
    assert _run(capsys, "attack-resign", bad, "--out", tmp_path / "f.pdf")[0] == 1


def test_directory_arguments(tmp_path, capsys, keys):
    assert _run(capsys, "verify", tmp_path, "--trusted-key", keys[0])[0] == 1
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    code, _ = _run(
        capsys, "sign", tmp_path / "contract_demo.pdf", "--key", keys[1], "--out", tmp_path
    )
    assert code == 1


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {
            "format": "pqc-pdf-public-key-v1",
            "alg": "ML-DSA-44",
            "public_key_b64": None,
            "fingerprint": "x",
        },
        {
            "format": "pqc-pdf-public-key-v1",
            "alg": ["a"],
            "public_key_b64": "AA==",
            "fingerprint": "x",
        },
        {
            "format": "pqc-pdf-public-key-v1",
            "alg": "ML-DSA-44",
            "public_key_b64": "!!",
            "fingerprint": "x",
        },
    ],
)
def test_malformed_trusted_key_files(tmp_path, capsys, doc):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    bad = tmp_path / "bad.pub.json"
    bad.write_text(json.dumps(doc))
    code, out = _run(capsys, "verify", tmp_path / "contract_demo.pdf", "--trusted-key", bad)
    assert code == 1 and "error:" in out.err


def test_not_json_key_file(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    bad = tmp_path / "bad.key.json"
    bad.write_text("{not json")
    code, _ = _run(
        capsys, "sign", tmp_path / "contract_demo.pdf", "--key", bad, "--out", tmp_path / "s.pdf"
    )
    assert code == 1


def test_classical_key_labelled_as_other_algorithm_rejected(tmp_path):
    with UnifiedSigner("ECDSA-P256") as s:
        kp = s.generate_keypair()
    save_keypair(tmp_path / "x", KeyPair("RSA-2048", kp.public_key, kp.secret_key))
    with pytest.raises(ValueError):
        load_keypair(tmp_path / "x.key.json")


def test_key_file_with_mismatched_public_key_rejected(tmp_path):
    with UnifiedSigner("ML-DSA-44") as a, UnifiedSigner("ML-DSA-44") as b:
        ka, kb = a.generate_keypair(), b.generate_keypair()
    save_keypair(tmp_path / "x", KeyPair("ML-DSA-44", kb.public_key, ka.secret_key))
    with pytest.raises(ValueError, match="does not match"):
        load_keypair(tmp_path / "x.key.json")
