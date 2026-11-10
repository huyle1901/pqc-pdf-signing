"""PDF fixtures for the live demo and the experiments.

- The demo contract is generated with fpdf2 and **compression disabled**, so the amount
  ``1,000,000`` appears verbatim in the content stream and can be tampered with in place
  while the file still opens.
- Synthetic PDFs (100 KB / 5 MB / 50 MB) contain one page plus an incompressible,
  seed-deterministic embedded attachment so the file reaches the requested size.
"""

from __future__ import annotations

import io
import random
from datetime import UTC, datetime
from pathlib import Path

from fpdf import FPDF
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, ByteStringObject

CONTRACT_AMOUNT = "1,000,000"
CONTRACT_FILE = "contract_demo.pdf"
_FIXED_DATE = datetime(2026, 11, 10, tzinfo=UTC)  # deterministic output
SYNTHETIC_SIZES: dict[str, int] = {
    "100KB": 100 * 1024,
    "5MB": 5 * 1024 * 1024,
    "50MB": 50 * 1024 * 1024,
}

_CLAUSE = (
    "Clause {n}. The Seller shall deliver the goods described in Annex A in full and in good "
    "condition. The Buyer shall inspect the goods within five (5) working days of delivery and "
    "notify the Seller in writing of any non-conformity. Disputes arising from this contract "
    "shall first be resolved by negotiation; failing that, they shall be referred to the "
    "competent court. This clause is binding on both parties and their successors."
)


def _contract_pdf(extra_pages: int) -> bytes:
    pdf = FPDF()
    pdf.set_compression(False)
    pdf.set_creation_date(_FIXED_DATE)
    pdf.set_title("Sales Contract No. 2026/PQC-01")
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "SALES CONTRACT No. 2026/PQC-01", new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.set_font("Helvetica", size=12)
    pdf.multi_cell(
        0,
        8,
        "Seller: Alpha Trading Co., Ltd.\n"
        "Buyer: Beta Manufacturing JSC\n"
        "Subject: supply of industrial components as listed in Annex A.\n\n"
        f"Total contract value: {CONTRACT_AMOUNT} VND\n\n"
        "Payment: bank transfer within thirty (30) days of delivery.\n"
        "This document is digitally signed with a post-quantum signature (FIPS 204 / FIPS 205).",
    )
    for page in range(extra_pages):
        pdf.add_page()
        pdf.set_font("Helvetica", size=11)
        for i in range(12):
            pdf.multi_cell(0, 6, _CLAUSE.format(n=page * 12 + i + 1))
            pdf.ln(2)
    return bytes(pdf.output())


def make_contract_pdf(path: Path, min_bytes: int = 0) -> Path:
    """Write the demo contract; add clause pages until the file is at least ``min_bytes``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pages = 0
    data = _contract_pdf(pages)
    if min_bytes and len(data) < min_bytes:
        per_page = len(_contract_pdf(1)) - len(data)
        pages = -(-(min_bytes - len(data)) // per_page)
        data = _contract_pdf(pages)
    path.write_bytes(data)
    return path


def _synthetic_pdf(payload_len: int, seed: int) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=595, height=842)
    payload = random.Random(seed).randbytes(max(payload_len, 0))
    writer.add_attachment("payload.bin", payload)
    # deterministic file identifier (pypdf would otherwise derive it from time)
    fixed_id = ByteStringObject(seed.to_bytes(16, "big"))
    writer._ID = ArrayObject([fixed_id, fixed_id])
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def make_synthetic_pdf(path: Path, size_bytes: int, seed: int = 0) -> Path:
    """Write a valid PDF of approximately ``size_bytes`` (±2%), deterministic per seed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    overhead = len(_synthetic_pdf(0, seed))
    path.write_bytes(_synthetic_pdf(size_bytes - overhead, seed))
    return path


def ensure_fixtures(data_dir: Path) -> dict[str, Path]:
    """Create any missing fixture PDFs in ``data_dir`` and return them by label."""
    data_dir = Path(data_dir)
    out = {
        "contract": data_dir / CONTRACT_FILE,
        "contract_100KB": data_dir / "contract_100KB.pdf",
    }
    if not out["contract"].exists():
        make_contract_pdf(out["contract"])
    if not out["contract_100KB"].exists():
        make_contract_pdf(out["contract_100KB"], min_bytes=100 * 1024)
    for label, size in SYNTHETIC_SIZES.items():
        p = data_dir / f"synthetic_{label}.pdf"
        if not p.exists():
            make_synthetic_pdf(p, size)
        out[label] = p
    return out
