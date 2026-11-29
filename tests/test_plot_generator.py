import shutil

from pqc_sign.cli import main
from pqc_sign.oqs_loader import REPO_ROOT
from pqc_sign.plot_generator import FIGURES, generate

SAMPLE = REPO_ROOT / "results" / "sample"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _sample_copy(tmp_path):
    dst = tmp_path / "run"
    shutil.copytree(SAMPLE, dst)
    return dst


def test_all_figures_from_sample(tmp_path):
    run = _sample_copy(tmp_path)
    paths = generate(run)
    names = {p.stem for p in paths}
    assert names == set(FIGURES)
    assert len(FIGURES) == 14
    for p in paths:
        assert p.parent == run / "figures"
        assert p.stat().st_size > 1000
        if p.suffix == ".png":
            assert p.read_bytes()[:8] == PNG_MAGIC
    assert {p.suffix for p in paths} == {".png", ".svg"}


def test_sample_figures_are_watermarked(tmp_path):
    run = _sample_copy(tmp_path)
    generate(run)
    svg = (run / "figures" / "fig1_time_sign.svg").read_text()
    assert "SAMPLE DATA" in svg and "NOT MEASUREMENTS" in svg
    assert "SAMPLE-FAKE" in svg  # footer carries the run_id


def test_partial_results_only_matching_figures(tmp_path):
    run = tmp_path / "partial"
    run.mkdir()
    shutil.copy(SAMPLE / "exp3_pdf_bloat.csv", run)
    paths = generate(run)
    assert {p.stem for p in paths} == {"fig6_pdf_bloat", "fig6_pdf_bloat_small"}


def test_rerun_is_idempotent(tmp_path):
    run = _sample_copy(tmp_path)
    first = sorted(p.name for p in generate(run))
    second = sorted(p.name for p in generate(run))
    assert first == second


def test_cli_plots(tmp_path, capsys):
    run = _sample_copy(tmp_path)
    assert main(["plots", str(run)]) == 0
    assert "fig6_pdf_bloat.png" in capsys.readouterr().out


def test_cli_plots_missing_dir(tmp_path, capsys):
    assert main(["plots", str(tmp_path / "nope")]) == 1


def test_mldsa_histogram_notes_samples_beyond_p99(tmp_path):
    from pqc_sign.csv_schema import read_csv, write_csv

    run = _sample_copy(tmp_path)
    name = "exp1_mldsa_distribution.csv"
    rows = read_csv(run / name)
    bulk = [dict(r, sample=i) for i in range(3) for r in rows]
    bulk.append(dict(bulk[0], sample=999, sign_time_ms=1000.0))  # one extreme outlier
    write_csv(run / name, bulk)
    generate(run)
    svg = (run / "figures" / "fig3_mldsa_histogram.svg").read_text()
    assert "samples &gt; p99 not shown" in svg
