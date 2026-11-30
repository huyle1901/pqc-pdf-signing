import io

from pypdf import PdfReader

from pqc_sign.fixtures import (
    CONTRACT_AMOUNT,
    ensure_fixtures,
    make_contract_pdf,
    make_synthetic_pdf,
)


def test_contract_contains_plain_amount(tmp_path):
    p = make_contract_pdf(tmp_path / "c.pdf")
    data = p.read_bytes()
    assert CONTRACT_AMOUNT.encode() in data  # uncompressed content stream
    assert len(PdfReader(io.BytesIO(data)).pages) >= 1


def test_contract_min_bytes(tmp_path):
    p = make_contract_pdf(tmp_path / "c.pdf", min_bytes=100 * 1024)
    assert p.stat().st_size >= 100 * 1024
    assert p.read_bytes().count(CONTRACT_AMOUNT.encode()) == 1


def test_synthetic_size_within_2pct_and_parseable(tmp_path):
    for size in (100 * 1024, 5 * 1024 * 1024):
        p = make_synthetic_pdf(tmp_path / f"s{size}.pdf", size)
        actual = p.stat().st_size
        assert abs(actual - size) <= 0.02 * size, (size, actual)
        assert len(PdfReader(p).pages) == 1


def test_synthetic_deterministic_per_seed(tmp_path):
    a = make_synthetic_pdf(tmp_path / "a.pdf", 50_000, seed=3).read_bytes()
    b = make_synthetic_pdf(tmp_path / "b.pdf", 50_000, seed=3).read_bytes()
    c = make_synthetic_pdf(tmp_path / "c.pdf", 50_000, seed=4).read_bytes()
    assert a == b and a != c


def test_ensure_fixtures_idempotent(tmp_path, monkeypatch):
    import pqc_sign.fixtures as fx

    monkeypatch.setattr(fx, "SYNTHETIC_SIZES", {"100KB": 100 * 1024, "5MB": 200 * 1024})
    first = ensure_fixtures(tmp_path)
    assert set(first) == {"contract", "contract_100KB", "100KB", "5MB"}
    mtimes = {k: p.stat().st_mtime_ns for k, p in first.items()}
    second = ensure_fixtures(tmp_path)
    assert {k: p.stat().st_mtime_ns for k, p in second.items()} == mtimes


def test_samples_are_deterministic():
    from pqc_sign.fixtures import SAMPLES

    assert list(SAMPLES) == ["contract", "invoice", "report", "signed", "corrupted", "not-a-pdf"]
    for sample_id, spec in SAMPLES.items():
        assert spec.id == sample_id and spec.title and spec.description
        assert spec.kind in ("pdf", "invalid")
        if sample_id != "signed":  # signed uses a key generated once per process
            assert spec.build() == spec.build(), sample_id
    assert SAMPLES["signed"].build() == SAMPLES["signed"].build()  # cached per process


def test_sample_pdfs_are_labelled_as_sample_data():
    from pqc_sign.fixtures import SAMPLES

    for spec in SAMPLES.values():
        if spec.kind == "pdf":
            meta = PdfReader(io.BytesIO(spec.build())).metadata
            assert "PQC Notary sample" in (meta.subject or ""), spec.id
