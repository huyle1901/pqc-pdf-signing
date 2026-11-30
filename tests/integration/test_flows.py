"""Cross-module flows: CLI, PDF signing, PKI, benchmark runner, plots and the HTTP API together."""

import base64
import dataclasses
import re

import pytest
from fastapi.testclient import TestClient

from pqc_sign import benchmark_runner as br
from pqc_sign import plot_generator
from pqc_sign.cli import main
from pqc_sign.crypto_wrapper import fingerprint, load_keypair, load_public_key
from pqc_sign.csv_schema import SAMPLE_RUN_ID, SCHEMAS, read_csv
from pqc_sign.pdf_signer import Status, inspect_pdf, verify_pdf
from pqc_sign.web.app import create_app


def _run(capsys, *argv):
    code = main([str(a) for a in argv])
    out = capsys.readouterr()
    assert "Traceback" not in out.out + out.err
    return code, out


def load_keypair_secret(client) -> bytes:
    """The session's Alice secret key bytes (read from the in-process session, not via HTTP)."""
    return client.app.state.session.alice.secret_key


def test_cli_sign_verify_tamper_forge(tmp_path, capsys):
    d = tmp_path
    assert _run(capsys, "fixtures", "--out", d, "--contract-only")[0] == 0
    assert _run(capsys, "keygen", "--alg", "ML-DSA-65", "--out", d / "alice")[0] == 0
    code, out = _run(
        capsys, "sign", d / "contract_demo.pdf", "--key", d / "alice.key.json", "--out", d / "s.pdf"
    )
    assert code == 0

    trusted = ("--trusted-key", d / "alice.pub.json")
    code, out = _run(capsys, "verify", d / "s.pdf", *trusted)
    assert code == Status.VALID.exit_code == 0 and "VALID" in out.out

    assert _run(capsys, "tamper", d / "s.pdf", "--out", d / "t.pdf")[0] == 0
    code, out = _run(capsys, "verify", d / "t.pdf", *trusted)
    assert code == Status.INVALID_SIGNATURE.exit_code != 0 and "INVALID_SIGNATURE" in out.out

    mallory = d / "mallory"
    assert (
        _run(
            capsys,
            "attack-resign",
            d / "s.pdf",
            "--out",
            d / "f.pdf",
            "--attacker-key-out",
            mallory,
        )[0]
        == 0
    )
    code, out = _run(capsys, "verify", d / "f.pdf", *trusted)
    assert code == Status.UNTRUSTED_SIGNER.exit_code and "UNTRUSTED_SIGNER" in out.out

    # the forgery is a perfectly valid signature by Mallory: pinning her key accepts it
    mallory_pub = ("--trusted-key", d / "mallory.pub.json")
    assert _run(capsys, "verify", d / "f.pdf", *mallory_pub)[0] == 0
    # the file and keys agree about who signed what
    alice_fp = fingerprint(*load_public_key(d / "alice.pub.json"))
    assert inspect_pdf(d / "s.pdf").key_fingerprint == alice_fp
    assert inspect_pdf(d / "f.pdf").key_fingerprint != alice_fp
    assert load_keypair(d / "alice.key.json").algorithm == "ML-DSA-65"


def test_cli_ca_issue_sign_verify_with_and_without_ca(tmp_path, capsys):
    d = tmp_path
    _run(capsys, "fixtures", "--out", d, "--contract-only")
    assert _run(capsys, "ca-init", "--alg", "ML-DSA-87", "--out", d / "ca")[0] == 0
    _run(capsys, "keygen", "--alg", "ML-DSA-44", "--out", d / "alice")
    code, out = _run(
        capsys,
        "ca-issue",
        "--ca",
        d / "ca.key.json",
        "--subject",
        "Alice",
        "--pub",
        d / "alice.pub.json",
        "--out",
        d / "alice.cert.json",
    )
    assert code == 0 and "Alice" in out.out
    assert (
        _run(
            capsys,
            "sign",
            d / "contract_demo.pdf",
            "--key",
            d / "alice.key.json",
            "--cert",
            d / "alice.cert.json",
            "--out",
            d / "s.pdf",
        )[0]
        == 0
    )

    code, out = _run(capsys, "verify", d / "s.pdf", "--ca", d / "ca.pub.json")
    assert code == 0 and "VALID" in out.out and "Alice" in out.out

    # a verifier that does not trust the CA (and pins nothing) must refuse to verify at all
    code, out = _run(capsys, "verify", d / "s.pdf")
    assert code == 1 and "needs at least one trusted key" in out.err
    # trusting some other CA: the signature is fine but nobody vouches for the signer
    _run(capsys, "ca-init", "--alg", "ML-DSA-44", "--out", d / "other")
    code, out = _run(capsys, "verify", d / "s.pdf", "--ca", d / "other.pub.json")
    assert code == Status.UNTRUSTED_SIGNER.exit_code and "UNTRUSTED_SIGNER" in out.out
    assert re.search(r"^status\s+UNTRUSTED_SIGNER$", out.out, re.MULTILINE)
    assert not re.search(
        r"^signer\s.*\(certified\)$", out.out, re.MULTILINE
    )  # no certified name was shown


def test_bench_to_csv_to_plots(tmp_path, capsys, monkeypatch):
    """quick profile restricted to a few algorithms: runner -> schema-valid CSVs -> figures."""
    quick = br.PROFILES["quick"]
    small = dataclasses.replace(
        quick,
        algorithms=("ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"),
        mldsa_samples=40,
        exp2_files={"100KB": 100 * 1024},
        exp2_memory_files=("100KB",),
        exp2_iterations=1,
        rejection_samples=5,
    )
    monkeypatch.setitem(br.PROFILES, "quick", small)
    results, data = tmp_path / "results", tmp_path / "data"
    code, out = _run(capsys, "bench", "--profile", "quick", "--out", results, "--data", data)
    assert code == 0
    (run_dir,) = [p for p in results.iterdir() if p.is_dir()]
    assert str(run_dir) in out.out

    for name in SCHEMAS:
        rows = read_csv(run_dir / name)  # read_csv validates the header against the schema
        assert rows, name
        assert {r["run_id"] for r in rows} == {run_dir.name} and run_dir.name != SAMPLE_RUN_ID

    code, out = _run(capsys, "plots", run_dir)
    assert code == 0
    figures = sorted((run_dir / "figures").iterdir())
    assert {p.stem for p in figures} == set(plot_generator.FIGURES)
    assert all(p.stat().st_size > 1000 for p in figures)
    assert all(str(p) in out.out for p in figures)


def test_http_story_leaves_files_and_consistent_checklists(tmp_path):
    ws = tmp_path / "ws"
    client = TestClient(create_app(ws))
    assert client.post("/api/contract").status_code == 200
    assert client.post("/api/keygen", json={"algorithm": "ML-DSA-44"}).status_code == 200
    assert client.post("/api/sign", json={"encoding": "binary"}).status_code == 200

    on_disk = {p.name for p in ws.iterdir()}
    assert {"original.pdf", "signed.pdf"} <= on_disk
    signed = ws / "signed.pdf"
    assert signed.read_bytes().startswith(ws.joinpath("original.pdf").read_bytes())

    v = client.post("/api/verify", json={"document": "signed"}).json()
    assert v["status"] == "VALID" and v["signer_name"] == "Alice"
    assert v["checks"] == {"content_intact": True, "no_extra_data": True, "signer_trusted": True}
    assert v["document_bytes"] == signed.stat().st_size

    client.post("/api/tamper")
    assert (ws / "tampered.pdf").read_bytes() != signed.read_bytes()
    v = client.post("/api/verify", json={"document": "tampered"}).json()
    assert v["status"] == "INVALID_SIGNATURE" and v["checks"]["content_intact"] is False

    client.post("/api/forge")
    v = client.post("/api/verify", json={"document": "forged"}).json()
    assert v["status"] == "UNTRUSTED_SIGNER"
    assert v["checks"] == {"content_intact": True, "no_extra_data": True, "signer_trusted": False}
    assert v["signer_name"] is None

    # the HTTP-served bytes are exactly the files on disk
    assert client.get("/files/signed.pdf").content == signed.read_bytes()
    # no API response may carry the secret key (raw or base64)
    secret = load_keypair_secret(client)
    assert secret
    for resp in (client.get("/api/state"), client.post("/api/verify", json={"document": "signed"})):
        body = resp.content
        assert secret not in body and base64.b64encode(secret) not in body
    # outside the session nobody trusts Alice's key: the file-level verifier says so
    result = verify_pdf(signed, [])
    assert result.status is Status.UNTRUSTED_SIGNER


@pytest.mark.parametrize("document", ["signed", "tampered", "forged"])
def test_http_documents_are_gone_after_reset(tmp_path, document):
    client = TestClient(create_app(tmp_path / "ws"))
    client.post("/api/contract")
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    client.post("/api/sign", json={})
    client.post("/api/tamper")
    client.post("/api/forge")
    assert client.post("/api/verify", json={"document": document}).status_code == 200
    client.post("/api/reset")
    r = client.post("/api/verify", json={"document": document})
    assert r.status_code == 409  # nothing survives a reset
    assert not list((tmp_path / "ws").glob("*.pdf"))
