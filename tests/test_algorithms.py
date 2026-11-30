import pytest

from pqc_sign.algorithms import ALGORITHMS, core_algorithms, get_algorithm, liboqs_ids
from pqc_sign.cli import main
from pqc_sign.oqs_loader import load_oqs


def test_all_liboqs_ids_enabled():
    enabled = set(load_oqs().get_enabled_sig_mechanisms())
    assert liboqs_ids() <= enabled, liboqs_ids() - enabled


def test_liboqs_sig_sizes_match_fips():
    oqs = load_oqs()
    expected = {
        "ML-DSA-44": 2420,
        "ML-DSA-65": 3309,
        "ML-DSA-87": 4627,
        "SLH-DSA-SHA2-128s": 7856,
        "SLH-DSA-SHA2-128f": 17088,
        "SLH-DSA-SHA2-192f": 35664,
        "SLH-DSA-SHA2-256s": 29792,
        "SLH-DSA-SHA2-256f": 49856,
    }
    for name, size in expected.items():
        with oqs.Signature(get_algorithm(name).backend_id) as s:
            assert s.details["length_signature"] == size, name


def test_registry_names_unique_and_core_excludes_hashslh():
    names = [a.name for a in ALGORITHMS]
    assert len(names) == len(set(names)) == 17
    assert "HashSLH-DSA-SHA2-128f" not in {a.name for a in core_algorithms()}
    assert len(core_algorithms()) == 16


def test_digest_alg_follows_security_level():
    assert get_algorithm("ML-DSA-44").digest_alg == "sha256"
    assert get_algorithm("ML-DSA-65").digest_alg == "sha384"
    assert get_algorithm("SLH-DSA-SHA2-256s").digest_alg == "sha512"
    assert get_algorithm("ECDSA-P384").digest_alg == "sha384"
    assert get_algorithm("RSA-2048").nist_level is None


def test_unknown_algorithm_lists_valid_names():
    with pytest.raises(KeyError, match="ML-DSA-65"):
        get_algorithm("ML-DSA-99")


def test_cli_algorithms_lists_all(capsys):
    assert main(["algorithms"]) == 0
    out = capsys.readouterr().out
    assert all(a.name in out for a in ALGORITHMS)
    assert "MISSING" not in out


def test_signature_size_upper_bound_is_explicit():
    from pqc_sign.algorithms import ALGORITHMS

    flagged = {a.name for a in ALGORITHMS if a.signature_size_is_upper_bound}
    assert flagged == {
        "ECDSA-P256",
        "ECDSA-P384",
        "Hybrid-ECDSA-P256+ML-DSA-44",
        "Composite-ML-DSA-65-ECDSA-P256",
    }
