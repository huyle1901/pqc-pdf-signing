"""The "Why now" timeline data: shape, ordering and sourcing."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pqc_sign.web as web

DATA = Path(web.__file__).parent / "static" / "whynow.json"
DATE = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")


def _entries() -> list[dict]:
    return json.loads(DATA.read_text(encoding="utf-8"))


def test_whynow_json_schema_and_sorted():
    entries = _entries()
    assert len(entries) >= 12
    for e in entries:
        assert set(e) == {"date", "title", "detail", "source", "confidence"}
        assert DATE.match(e["date"]), e["date"]
        assert e["title"].strip() and e["detail"].strip()
        assert e["confidence"] in {"primary", "secondary"}
        assert set(e["source"]) == {"name", "id_or_url_text"}
        assert e["source"]["name"].strip() and e["source"]["id_or_url_text"].strip()
    # Plain string order is chronological for YYYY, YYYY-MM and YYYY-MM-DD (a prefix sorts first).
    dates = [e["date"] for e in entries]
    assert dates == sorted(dates)


def test_whynow_covers_the_required_items():
    text = json.dumps(_entries())
    for needle in (
        "FIPS 204",
        "RFC 9881",
        "RFC 9814",
        "RFC 9909",
        "TS 119 312",
        "IR 8547",
        "RFC 10073",
        "GHSA-4v62-6gqr-8xw7",
        "CNSA 2.0",
        "Merkle Tree Certificates",
    ):
        assert needle in text, needle
    assert any(e["confidence"] == "secondary" for e in _entries())
