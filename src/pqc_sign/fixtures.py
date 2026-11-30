"""PDF fixtures for the live demo and the experiments.

- The demo contract is generated with fpdf2 and **compression disabled**, so the amount
  ``1,000,000`` appears verbatim in the content stream and can be tampered with in place
  while the file still opens.
- Synthetic PDFs (100 KB / 5 MB / 50 MB) contain one page plus an incompressible,
  seed-deterministic embedded attachment so the file reaches the requested size.
"""

from __future__ import annotations

import functools
import io
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from fpdf import FPDF
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, ByteStringObject

from pqc_sign.crypto_wrapper import KeyPair, UnifiedSigner
from pqc_sign.pdf_signer import sign_bytes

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


SAMPLE_LABEL = "PQC Notary sample"


def _contract_pdf(extra_pages: int, subject: str | None = None) -> bytes:
    pdf = FPDF()
    pdf.set_compression(False)
    pdf.set_creation_date(_FIXED_DATE)
    pdf.set_title("Sales Contract No. 2026/PQC-01")
    if subject:
        pdf.set_subject(subject)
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


# ---------------------------------------------------------------- demo sample documents


# (name, algorithm) -> key pair; lets the demo supply a persistent "Previous signer" key
KeyLoader = Callable[[str, str], KeyPair]


def _static(builder: Callable[[], bytes]) -> Callable[[KeyLoader | None], bytes]:
    return lambda _keys=None: builder()


@dataclass(frozen=True)
class SampleSpec:
    """A document offered by the demo UI; ``kind="invalid"`` samples must be refused on load."""

    id: str
    title: str
    description: str
    kind: Literal["pdf", "invalid"]
    build: Callable[[KeyLoader | None], bytes]


def _sample_pdf(title: str, pages: list[list[str]]) -> bytes:
    pdf = FPDF()
    pdf.set_compression(False)
    pdf.set_creation_date(_FIXED_DATE)
    pdf.set_title(title)
    pdf.set_subject(f"{SAMPLE_LABEL}: {title}")
    for lines in pages:
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 16)
        pdf.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", size=11)
        for line in lines:
            pdf.multi_cell(0, 6, line, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)
    return bytes(pdf.output())


def _sample_contract() -> bytes:
    return _contract_pdf(0, subject=f"{SAMPLE_LABEL}: sales contract")


def _sample_invoice() -> bytes:
    return _sample_pdf(
        "Invoice No. INV-2026-0042",
        [
            [
                "Issued by: Alpha Trading Co., Ltd.",
                "Billed to: Beta Manufacturing JSC",
                "Item 1: industrial bearings x 400 at 1,250 VND = 500,000 VND",
                "Item 2: steel housings x 200 at 2,500 VND = 500,000 VND",
                "Total due: 1,000,000 VND, payable within thirty (30) days.",
            ]
        ],
    )


_REPORT_SECTIONS = (
    ("Summary", "This report reviews the quarter and records the figures the board asked for."),
    ("Operations", "Deliveries were completed on schedule and the inspection backlog was cleared."),
    ("Finance", "Revenue grew against the previous quarter while operating costs stayed flat."),
    ("Risks", "Supplier concentration remains the main risk and a second source is being sought."),
    ("Security", "All outgoing contracts are now signed digitally and archived with their keys."),
    ("Outlook", "Next quarter focuses on capacity, onboarding and the renewal of key contracts."),
)


def _sample_report() -> bytes:
    pages = [[f"{heading}. {body} " * 6 for _ in range(3)] for heading, body in _REPORT_SECTIONS]
    return _sample_pdf("Quarterly Report Q3 2026", pages)


@functools.cache
def _process_signer_key() -> KeyPair:
    # liboqs has no seeded key generation: without a key store the "signed" sample uses a key
    # generated once per process, so it is stable within a process only.
    with UnifiedSigner("ML-DSA-44") as s:
        return s.generate_keypair()


@functools.cache
def _sample_signed_cached() -> bytes:
    return _sample_signed_with(_process_signer_key())


def _sample_signed_with(key: KeyPair) -> bytes:
    with UnifiedSigner("ML-DSA-44") as s:
        s.load_keypair(key)
        return sign_bytes(_sample_contract(), s, signed_at="2026-11-10T09:00:00Z")


def _sample_signed(keys: KeyLoader | None = None) -> bytes:
    if keys is None:
        return _sample_signed_cached()
    return _sample_signed_with(keys("previous-signer", "ML-DSA-44"))


def _sample_corrupted() -> bytes:
    data = _sample_contract()
    return data[: len(data) // 2]


def _sample_not_a_pdf() -> bytes:
    return b"This is plain text, not a PDF document.\n"


SAMPLES: dict[str, SampleSpec] = {
    s.id: s
    for s in (
        SampleSpec(
            "contract",
            "Sales contract",
            "The demo contract worth 1,000,000 VND.",
            "pdf",
            _static(_sample_contract),
        ),
        SampleSpec(
            "invoice",
            "Invoice",
            "A one-page invoice for the same goods.",
            "pdf",
            _static(_sample_invoice),
        ),
        SampleSpec(
            "report",
            "Quarterly report (6 pages)",
            "A multi-page text document.",
            "pdf",
            _static(_sample_report),
        ),
        SampleSpec(
            "signed",
            "Contract already signed by someone else",
            "Signed by a previous signer the notary does not know: untrusted until re-signed.",
            "pdf",
            _sample_signed,
        ),
        SampleSpec(
            "corrupted",
            "Corrupted PDF",
            "A truncated file that cannot be parsed; the demo refuses it.",
            "invalid",
            _static(_sample_corrupted),
        ),
        SampleSpec(
            "not-a-pdf",
            "Not a PDF",
            "Plain text with a .pdf name; the demo refuses it.",
            "invalid",
            _static(_sample_not_a_pdf),
        ),
    )
}
