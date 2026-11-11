import os
import subprocess

from pqc_sign.cli import main
from pqc_sign.oqs_loader import REPO_ROOT


def _run(capsys, *argv):
    code = main([str(a) for a in argv])
    return code, capsys.readouterr()


def test_cli_full_flow_exit_codes(tmp_path, capsys):
    d = tmp_path
    assert _run(capsys, "fixtures", "--out", d, "--contract-only")[0] == 0
    contract = d / "contract_demo.pdf"
    assert contract.exists()

    code, out = _run(capsys, "keygen", "--alg", "ML-DSA-65", "--out", d / "alice")
    assert code == 0 and "alice.pub.json" in out.out
    assert (d / "alice.key.json").exists()

    code, out = _run(
        capsys, "sign", contract, "--key", d / "alice.key.json", "--out", d / "signed.pdf"
    )
    assert code == 0 and "ML-DSA-65" in out.out

    code, out = _run(capsys, "verify", d / "signed.pdf", "--trusted-key", d / "alice.pub.json")
    assert code == 0 and "VALID" in out.out

    assert _run(capsys, "tamper", d / "signed.pdf", "--out", d / "tampered.pdf")[0] == 0
    code, out = _run(capsys, "verify", d / "tampered.pdf", "--trusted-key", d / "alice.pub.json")
    assert code == 2 and "INVALID_SIGNATURE" in out.out

    code, out = _run(
        capsys,
        "attack-resign",
        d / "signed.pdf",
        "--out",
        d / "forged.pdf",
        "--attacker-key-out",
        d / "mallory",
    )
    assert code == 0 and (d / "mallory.pub.json").exists()
    code, out = _run(capsys, "verify", d / "forged.pdf", "--trusted-key", d / "alice.pub.json")
    assert code == 3 and "UNTRUSTED_SIGNER" in out.out


def test_cli_sign_binary_encoding(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    _run(capsys, "keygen", "--alg", "ECDSA-P256", "--out", tmp_path / "k")
    code, out = _run(
        capsys,
        "sign",
        tmp_path / "contract_demo.pdf",
        "--key",
        tmp_path / "k.key.json",
        "--out",
        tmp_path / "s.pdf",
        "--encoding",
        "binary",
    )
    assert code == 0
    code, out = _run(capsys, "verify", tmp_path / "s.pdf", "--trust-store", tmp_path)
    assert code == 0


def test_cli_verify_requires_trust(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    code, out = _run(capsys, "verify", tmp_path / "contract_demo.pdf")
    assert code == 1 and "trusted" in out.err


def test_cli_verify_not_signed_exit_5(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    _run(capsys, "keygen", "--alg", "ML-DSA-44", "--out", tmp_path / "k")
    code, out = _run(
        capsys, "verify", tmp_path / "contract_demo.pdf", "--trusted-key", tmp_path / "k.pub.json"
    )
    assert code == 5 and "NOT_SIGNED" in out.out


def test_cli_inspect_prints_alg(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    _run(capsys, "keygen", "--alg", "SLH-DSA-SHA2-128f", "--out", tmp_path / "k")
    _run(
        capsys,
        "sign",
        tmp_path / "contract_demo.pdf",
        "--key",
        tmp_path / "k.key.json",
        "--out",
        tmp_path / "s.pdf",
    )
    code, out = _run(capsys, "inspect", tmp_path / "s.pdf")
    assert code == 0 and "SLH-DSA-SHA2-128f" in out.out and "17088" in out.out


def test_cli_tamper_missing_text_exit_1(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    code, out = _run(
        capsys,
        "tamper",
        tmp_path / "contract_demo.pdf",
        "--out",
        tmp_path / "t.pdf",
        "--find",
        "XYZ",
        "--replace",
        "ABC",
    )
    assert code == 1 and "XYZ" in out.err


def test_cli_missing_file_exit_1(tmp_path, capsys):
    code, out = _run(capsys, "inspect", tmp_path / "nope.pdf")
    assert code == 1 and "nope.pdf" in out.err


def test_demo_script_auto_runs(tmp_path):
    env = {**os.environ, "DEMO_DIR": str(tmp_path / "demo")}
    r = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "demo.sh"), "--auto"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    for status in ("VALID", "INVALID_SIGNATURE", "UNTRUSTED_SIGNER"):
        assert status in r.stdout


def test_demo_script_refuses_to_wipe_a_foreign_directory(tmp_path):
    precious = tmp_path / "precious"
    precious.mkdir()
    (precious / "thesis.docx").write_text("do not delete")
    env = {**os.environ, "DEMO_DIR": str(precious)}
    r = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "demo.sh"), "--auto"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode != 0 and "refusing" in r.stderr
    assert (precious / "thesis.docx").exists()


def test_cli_ca_flow(tmp_path, capsys):
    d = tmp_path
    assert _run(capsys, "fixtures", "--out", d, "--contract-only")[0] == 0
    code, out = _run(capsys, "ca-init", "--alg", "ML-DSA-87", "--out", d / "ca")
    assert code == 0 and (d / "ca.pub.json").exists()
    _run(capsys, "keygen", "--alg", "ML-DSA-65", "--out", d / "alice")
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
    code, _ = _run(
        capsys,
        "sign",
        d / "contract_demo.pdf",
        "--key",
        d / "alice.key.json",
        "--cert",
        d / "alice.cert.json",
        "--out",
        d / "signed.pdf",
    )
    assert code == 0
    code, out = _run(capsys, "verify", d / "signed.pdf", "--ca", d / "ca.pub.json")
    assert code == 0 and "VALID" in out.out and "Alice" in out.out
    assert "[x] content intact" in out.out and "[x] signer trusted" in out.out
    _run(capsys, "attack-resign", d / "signed.pdf", "--out", d / "forged.pdf")
    code, out = _run(capsys, "verify", d / "forged.pdf", "--ca", d / "ca.pub.json")
    assert code == 3 and "[ ] signer trusted" in out.out


def test_cli_verify_prints_checklist_for_tamper(tmp_path, capsys):
    d = tmp_path
    _run(capsys, "fixtures", "--out", d, "--contract-only")
    _run(capsys, "keygen", "--alg", "ECDSA-P256", "--out", d / "k")
    _run(capsys, "sign", d / "contract_demo.pdf", "--key", d / "k.key.json", "--out", d / "s.pdf")
    _run(capsys, "tamper", d / "s.pdf", "--out", d / "t.pdf")
    code, out = _run(capsys, "verify", d / "t.pdf", "--trusted-key", d / "k.pub.json")
    assert code == 2 and "[ ] content intact" in out.out and "[x] signer trusted" in out.out
