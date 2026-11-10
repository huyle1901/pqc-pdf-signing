from pqc_sign.algorithms import core_algorithms
from pqc_sign.cli import main
from pqc_sign.csv_schema import SAMPLE_RUN_ID, SCHEMAS, read_csv
from pqc_sign.oqs_loader import REPO_ROOT
from pqc_sign.sample_data import write_sample_results


def test_sample_files_cover_every_schema_and_are_marked_fake(tmp_path):
    paths = write_sample_results(tmp_path)
    assert {p.name for p in paths} == set(SCHEMAS)
    for p in paths:
        rows = read_csv(p)
        assert rows, p.name
        assert all(r["run_id"] == SAMPLE_RUN_ID for r in rows), p.name


def test_sample_is_deterministic_per_seed(tmp_path):
    a = write_sample_results(tmp_path / "a", seed=1)
    b = write_sample_results(tmp_path / "b", seed=1)
    assert [p.read_bytes() for p in a] == [p.read_bytes() for p in b]


def test_sample_uses_registry_names_and_real_sizes(tmp_path):
    write_sample_results(tmp_path)
    rows = read_csv(tmp_path / "exp1_summary.csv")
    assert {r["algorithm"] for r in rows} == {a.name for a in core_algorithms()}
    sig = {r["algorithm"]: r["sig_bytes"] for r in rows if r["operation"] == "sign"}
    assert sig["ML-DSA-65"] == "3309"
    assert sig["SLH-DSA-SHA2-256f"] == "49856"


def test_sample_modes_and_file_labels(tmp_path):
    write_sample_results(tmp_path)
    rows = read_csv(tmp_path / "exp2_filesize_impact.csv")
    assert {r["file_label"] for r in rows} == {"100KB", "5MB", "50MB"}
    assert {(r["algorithm"], r["mode"]) for r in rows} == {
        ("ML-DSA-65", "pure"),
        ("ML-DSA-65", "app-prehash"),
        ("SLH-DSA-SHA2-128f", "pure"),
        ("SLH-DSA-SHA2-128f", "app-prehash"),
        ("HashSLH-DSA-SHA2-128f", "hash-slh-dsa"),
    }
    assert {r["operation"] for r in rows} == {"sign", "verify"}
    mem = read_csv(tmp_path / "exp2_memory.csv")
    assert "app-prehash-stream" in {r["mode"] for r in mem}


def test_floats_use_dot_decimal(tmp_path):
    write_sample_results(tmp_path)
    row = read_csv(tmp_path / "exp1_summary.csv")[0]
    assert "." in row["mean_ms"] and "," not in row["mean_ms"]
    float(row["mean_ms"])


def test_cli_sample_csv(tmp_path, capsys):
    assert main(["sample-csv", "--out", str(tmp_path)]) == 0
    assert len(list(tmp_path.glob("*.csv"))) == len(SCHEMAS)


def test_data_dictionary_documents_every_column():
    doc = (REPO_ROOT / "docs" / "csv-data-dictionary.md").read_text(encoding="utf-8")
    for name, cols in SCHEMAS.items():
        assert name in doc, name
        for c in cols:
            assert f"`{c}`" in doc, (name, c)


def test_committed_sample_matches_generator(tmp_path):
    fresh = write_sample_results(tmp_path)
    for p in fresh:
        committed = REPO_ROOT / "results" / "sample" / p.name
        assert committed.read_bytes() == p.read_bytes(), p.name
