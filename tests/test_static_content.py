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


def test_readme_shortcut_table_matches_the_key_actions():
    """README.md lists exactly the actions of KEY_ACTIONS in keys.js (keys and labels)."""
    keys_js = (Path(web.__file__).parent / "static" / "keys.js").read_text(encoding="utf-8")
    block = keys_js[
        keys_js.index("const KEY_ACTIONS") : keys_js.index(
            "// ---", keys_js.index("const KEY_ACTIONS")
        )
    ]
    actions = re.findall(r'shown: \[([^\]]*)\], group: "([^"]+)",\s*label: "([^"]+)"', block)
    expected = [
        (group, " or ".join(re.findall(r'"([^"]+)"', shown)), label)
        for shown, group, label in actions
    ]
    readme = (Path(web.__file__).parents[3] / "README.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (Story|Documents|Views|Display) \| (.+?) \| (.+?) \|$", readme, re.M)
    assert len(expected) >= 10
    assert rows == expected


def test_whynow_fips_entry_cites_both_standards():
    fips = next(e for e in _entries() if e["title"].startswith("NIST publishes FIPS 204"))
    assert "FIPS 204" in fips["source"]["id_or_url_text"]
    assert "FIPS 205" in fips["source"]["id_or_url_text"]


def test_whynow_has_no_placeholder_wording():
    assert not [e["title"] for e in _entries() if "undated" in e["detail"].lower()]


def test_whynow_ir_8547_date_is_primary_and_details_are_secondary():
    entries = [e for e in _entries() if "IR 8547" in e["title"]]
    by_confidence = {e["confidence"]: e for e in entries}
    assert set(by_confidence) == {"primary", "secondary"}
    assert "csrc.nist.gov" in by_confidence["primary"]["source"]["id_or_url_text"]
    assert by_confidence["primary"]["date"] == by_confidence["secondary"]["date"]
    assert "postquantum.com" in by_confidence["secondary"]["source"]["id_or_url_text"]
