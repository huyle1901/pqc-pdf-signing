import json

from pqc_sign import benchmark_runner as br
from pqc_sign.csv_schema import SAMPLE_RUN_ID, SCHEMAS, read_csv

TINY = br.Profile(
    name="tiny",
    warmup=1,
    iterations_fast=2,
    iterations_slh_f128=2,
    iterations_slh_slow=2,
    mldsa_samples=3,
    exp2_files={"100KB": 100 * 1024},
    exp2_iterations=1,
    exp2_memory=True,
    exp2_memory_files=("100KB",),
    exp3_inputs=("contract_demo.pdf",),
    algorithms=("ECDSA-P256", "ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"),
    rejection_samples=2,
)


def test_run_writes_env_and_all_csvs(tmp_path):
    run_dir = br.run(TINY, out_root=tmp_path / "results", data_dir=tmp_path / "data")
    assert run_dir.parent == tmp_path / "results"
    env = json.loads((run_dir / "env.json").read_text())
    assert env["profile"]["name"] == "tiny" and env["run_id"] == run_dir.name
    assert env["liboqs"]["version"] == "0.16.0"
    for name in SCHEMAS:
        rows = read_csv(run_dir / name)
        assert rows, name
        assert all(r["run_id"] == run_dir.name != SAMPLE_RUN_ID for r in rows), name
    # missing fixtures were generated on demand
    assert (tmp_path / "data" / "contract_demo.pdf").exists()
    assert (tmp_path / "data" / "synthetic_100KB.pdf").exists()


def test_run_only_exp3(tmp_path):
    run_dir = br.run(TINY, out_root=tmp_path, data_dir=tmp_path / "data", only={"exp3"})
    assert sorted(p.name for p in run_dir.iterdir()) == ["env.json", "exp3_pdf_bloat.csv"]


def test_runs_in_same_second_do_not_collide(tmp_path, monkeypatch):
    monkeypatch.setattr(br, "_timestamp", lambda: "20261110-120000")
    a = br.run(TINY, out_root=tmp_path, data_dir=tmp_path / "data", only={"exp3"})
    b = br.run(TINY, out_root=tmp_path, data_dir=tmp_path / "data", only={"exp3"})
    assert a != b and b.name == a.name + "-2"


def test_cli_bench_unknown_profile(capsys):
    import pytest

    from pqc_sign.cli import main

    with pytest.raises(SystemExit) as e:
        main(["bench", "--profile", "nope"])
    assert e.value.code == 2
    assert "invalid choice: 'nope'" in capsys.readouterr().err
