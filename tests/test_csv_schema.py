import pytest

from pqc_sign.csv_schema import SAMPLE_RUN_ID, SCHEMAS, read_csv, write_csv


def test_schema_files_and_key_columns_match_spec():
    assert set(SCHEMAS) == {
        "exp1_raw.csv",
        "exp1_summary.csv",
        "exp1_mldsa_distribution.csv",
        "exp1_mldsa_rejections.csv",
        "exp2_filesize_impact.csv",
        "exp2_memory.csv",
        "exp2_sha2_vs_shake.csv",
        "exp3_pdf_bloat.csv",
    }
    assert SCHEMAS["exp2_filesize_impact.csv"] == (
        "run_id", "algorithm", "mode", "operation", "file_label", "file_bytes",
        "iteration", "t_read_ms", "t_hash_ms", "t_crypto_ms", "t_total_ms",
    )  # fmt: skip
    assert SCHEMAS["exp3_pdf_bloat.csv"][:3] == ("run_id", "input_file", "algorithm")
    assert SCHEMAS["exp1_raw.csv"][-1] == "sig_bytes"
    assert "sig_bytes_max" in SCHEMAS["exp1_summary.csv"]
    assert all(cols[0] == "run_id" for cols in SCHEMAS.values())
    assert SAMPLE_RUN_ID == "SAMPLE-FAKE"


def _row(name: str) -> dict:
    return {c: 1 for c in SCHEMAS[name]}


def test_write_rejects_missing_column(tmp_path):
    row = _row("exp1_raw.csv")
    del row["sig_bytes"]
    with pytest.raises(ValueError, match="sig_bytes"):
        write_csv(tmp_path / "exp1_raw.csv", [row])


def test_write_rejects_extra_column(tmp_path):
    with pytest.raises(ValueError, match="bogus"):
        write_csv(tmp_path / "exp1_raw.csv", [{**_row("exp1_raw.csv"), "bogus": 1}])


def test_write_unknown_file_name(tmp_path):
    with pytest.raises(ValueError, match="nope.csv"):
        write_csv(tmp_path / "nope.csv", [])


def test_roundtrip_header_order_dot_decimal_and_none_as_empty(tmp_path):
    cols = SCHEMAS["exp1_raw.csv"]
    row = dict(zip(cols, ["r", "ML-DSA-44", "ml-dsa", 2, "verify", 0, 0.125, None], strict=True))
    # dict order deliberately scrambled: writer must emit schema order
    scrambled = dict(reversed(list(row.items())))
    assert write_csv(tmp_path / "exp1_raw.csv", [scrambled]) == 1
    lines = (tmp_path / "exp1_raw.csv").read_text(encoding="utf-8").splitlines()
    assert lines[0] == ",".join(cols)
    assert lines[1] == "r,ML-DSA-44,ml-dsa,2,verify,0,0.125,"
    assert read_csv(tmp_path / "exp1_raw.csv")[0]["algorithm"] == "ML-DSA-44"


def test_write_creates_parent_dirs(tmp_path):
    write_csv(tmp_path / "a" / "b" / "exp1_raw.csv", [_row("exp1_raw.csv")])
    assert (tmp_path / "a" / "b" / "exp1_raw.csv").exists()


def test_read_rejects_wrong_header(tmp_path):
    p = tmp_path / "exp1_raw.csv"
    p.write_text("run_id,algorithm\nx,y\n", encoding="utf-8")
    with pytest.raises(ValueError, match="header"):
        read_csv(p)


@pytest.mark.parametrize("line", ["a,b", "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t"])
def test_read_rejects_rows_with_the_wrong_number_of_fields(tmp_path, line):
    path = tmp_path / "exp3_pdf_bloat.csv"
    path.write_text(",".join(SCHEMAS[path.name]) + "\n" + line + "\n")
    with pytest.raises(ValueError, match="line 2"):
        read_csv(path)
