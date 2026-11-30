"""Extract the RFC 10073 id-MLDSA65-ECDSA-P256-SHA512 test vector into a JSON fixture.

Usage: python scripts/extract_rfc10073_vector.py rfc10073.txt [out.json]

The RFC text (https://www.rfc-editor.org/rfc/rfc10073.txt) wraps base64 values across lines and
interleaves page footers/headers; those are stripped here. Only the public values the tests need
are written (no private keys).
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path

URL = "https://www.rfc-editor.org/rfc/rfc10073.txt"
TC_ID = "id-MLDSA65-ECDSA-P256-SHA512"
MESSAGE = b"The quick brown fox jumps over the lazy dog."
CTX = b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "tests/vectors/rfc10073_mldsa65_ecdsa_p256.json"


def _clean_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if re.match(r"^RFC 10073\s", line) or re.search(r"\[Page \d+\]$", line):
            continue
        lines.append(line)
    return lines


def _field(lines: list[str], name: str) -> bytes:
    """Concatenate the wrapped base64 string of ``"name": "..."`` and decode it."""
    start = next(i for i, ln in enumerate(lines) if ln.startswith(f'"{name}": "'))
    chunks = []
    for ln in lines[start:]:
        chunks.append(ln)
        if ln.rstrip(",").endswith('"'):
            break
    joined = "".join(chunks)
    value = joined.split(": ", 1)[1].strip().rstrip(",").strip('"')
    return base64.b64decode(value, validate=True)


def extract(rfc_text: str) -> dict:
    lines = _clean_lines(rfc_text)
    begin = next(i for i, ln in enumerate(lines) if ln == f'"tcId": "{TC_ID}",')
    block = lines[begin:]
    nxt = next((i for i, ln in enumerate(block[1:], 1) if ln.startswith('"tcId"')), len(block))
    block = block[:nxt]
    return {
        "source": URL,
        "tcId": TC_ID,
        "pk": _field(block, "pk").hex(),
        "s": _field(block, "s").hex(),
        "sWithContext": _field(block, "sWithContext").hex(),
        "message": MESSAGE.hex(),
        "ctx": CTX.hex(),
    }


def main(argv: list[str]) -> int:
    if not 2 <= len(argv) <= 3:
        print(__doc__)
        return 2
    out = Path(argv[2]) if len(argv) == 3 else DEFAULT_OUT
    doc = extract(Path(argv[1]).read_text(encoding="utf-8"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
