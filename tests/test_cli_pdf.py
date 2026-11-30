import os
import subprocess

import pytest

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


# ------------------------------------------------------------------ other sub-commands


def test_algorithms_table_lists_every_algorithm_without_missing(capsys):
    from pqc_sign.algorithms import ALGORITHMS

    code, out = _run(capsys, "algorithms")
    rows = out.out.strip().splitlines()[2:]  # header and rule
    assert code == 0 and len(rows) == len(ALGORITHMS)
    assert "MISSING" not in out.out
    ml44 = next(r for r in rows if r.startswith("ML-DSA-44 "))
    assert "1312" in ml44 and "2560" in ml44 and "2420" in ml44  # FIPS 204 sizes


def test_algorithms_reports_missing_liboqs_mechanisms(capsys, monkeypatch):
    from types import SimpleNamespace

    from pqc_sign import cli

    monkeypatch.setattr(
        cli, "load_oqs", lambda: SimpleNamespace(get_enabled_sig_mechanisms=lambda: [])
    )
    code, out = _run(capsys, "algorithms")
    assert code == 1
    assert "MISSING" in out.out and "ML-DSA-44" in out.out
    assert next(r for r in out.out.splitlines() if r.startswith("RSA-2048")).endswith("OK")


def test_fixtures_without_flag_prints_every_generated_file(capsys, monkeypatch, tmp_path):
    from pqc_sign import fixtures

    files = {}
    for label, size in (("synthetic_100KB", 100), ("synthetic_5MB", 2_000_000)):
        files[label] = tmp_path / f"{label}.pdf"
        files[label].write_bytes(b"x" * size)
    monkeypatch.setattr(fixtures, "ensure_fixtures", lambda out: files)
    code, out = _run(capsys, "fixtures", "--out", tmp_path)
    assert code == 0
    assert "synthetic_100KB" in out.out and "100 B" in out.out
    assert "synthetic_5MB" in out.out and "2.0 MB" in out.out


def test_status_is_coloured_only_on_a_terminal(monkeypatch):
    import sys

    from pqc_sign import cli

    class Tty:
        def isatty(self):
            return True

    assert cli._color("VALID") == "VALID"  # pytest captures stdout: not a terminal
    monkeypatch.setattr(sys, "stdout", Tty())
    coloured = cli._color("VALID")
    assert coloured.startswith("\x1b[") and "VALID" in coloured and coloured.endswith(cli._RESET)
    assert cli._color("SOMETHING-ELSE").endswith(cli._RESET)  # unknown status: no colour code


def test_verify_missing_file_is_a_clean_error(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    _run(capsys, "keygen", "--alg", "ML-DSA-44", "--out", tmp_path / "k")
    code, out = _run(
        capsys, "verify", tmp_path / "missing.pdf", "--trusted-key", tmp_path / "k.pub.json"
    )
    assert code == 1 and "file not found" in out.err


def test_inspect_unsigned_pdf(tmp_path, capsys):
    _run(capsys, "fixtures", "--out", tmp_path, "--contract-only")
    code, out = _run(capsys, "inspect", tmp_path / "contract_demo.pdf")
    assert code == 0 and "no PQC signature found" in out.out


def test_plots_on_missing_directory_is_a_clean_error(tmp_path, capsys):
    code, out = _run(capsys, "plots", tmp_path / "nope")
    assert code == 1 and "results directory not found" in out.err


def test_bench_passes_profile_paths_and_experiment_subset(tmp_path, capsys, monkeypatch):
    from pqc_sign import benchmark_runner

    calls = []

    def fake_run(profile, out, data, only=None):
        calls.append((profile.name, out, data, only))
        return out / "run-1"

    monkeypatch.setattr(benchmark_runner, "run", fake_run)
    code, out = _run(
        capsys,
        "bench",
        *("--profile", "quick", "--out", tmp_path / "r", "--data", tmp_path / "d"),
        *("--only", "exp1, exp3"),
    )
    assert code == 0 and f"results written to {tmp_path / 'r' / 'run-1'}" in out.out
    assert calls == [("quick", tmp_path / "r", tmp_path / "d", {"exp1", "exp3"})]
    _run(capsys, "bench", "--out", tmp_path / "r", "--data", tmp_path / "d")
    assert calls[-1][3] is None  # no --only: every experiment


def test_bench_unknown_experiment_is_a_clean_error(tmp_path, capsys):
    code, out = _run(capsys, "bench", "--out", tmp_path, "--data", tmp_path, "--only", "exp9")
    assert code == 1 and "unknown experiments" in out.err


def test_ui_starts_uvicorn_on_the_requested_address(capsys, monkeypatch):
    import threading

    import uvicorn
    from fastapi import FastAPI

    served = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: served.update(app=app, **kw))
    timers = []

    class FakeTimer:
        def __init__(self, delay, fn, args=()):
            timers.append((delay, fn, args))

        def start(self):
            timers[-1] += ("started",)

    monkeypatch.setattr(threading, "Timer", FakeTimer)
    code, out = _run(capsys, "ui", "--host", "127.0.0.1", "--port", "9123", "--no-open")
    assert code == 0 and "http://127.0.0.1:9123/" in out.out
    assert isinstance(served["app"], FastAPI)
    assert (served["host"], served["port"]) == ("127.0.0.1", 9123)
    assert timers == []  # --no-open: no browser

    _run(capsys, "ui", "--port", "9124")
    assert len(timers) == 1 and timers[0][2] == ("http://127.0.0.1:9124/",)
    assert timers[0][-1] == "started"


def test_module_entry_point_exits_with_main_status(tmp_path, monkeypatch):
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["pqc-pdf", "plots", str(tmp_path / "nope")])
    with pytest.warns(RuntimeWarning), pytest.raises(SystemExit) as exc:
        runpy.run_module("pqc_sign.cli", run_name="__main__")
    assert exc.value.code == 1


def test_ui_recording_flag_enables_recording_keys(capsys, monkeypatch, tmp_path):
    import uvicorn

    monkeypatch.setenv("HOME", str(tmp_path))
    served = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: served.update(app=app))
    code, out = _run(capsys, "ui", "--no-open", "--recording")
    assert code == 0 and "recording keys" in out.out
    assert served["app"].state.session.state()["recording"] is True
    assert (tmp_path / ".pqc-notary-recording" / "keys").is_dir()


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_ui_recording_refuses_an_unwritable_key_directory(capsys, monkeypatch, tmp_path):
    import uvicorn

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: pytest.fail("must not start"))
    workdir = tmp_path / ".pqc-notary-recording"
    workdir.mkdir(mode=0o500)
    try:
        code, out = _run(capsys, "ui", "--no-open", "--recording")
    finally:
        workdir.chmod(0o700)
    assert code == 1
    assert out.err.count("\n") == 1 and out.err.startswith("error: ")
    assert "recording key directory" in out.err
