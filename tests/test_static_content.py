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


STANDARDS = Path(web.__file__).parent / "static" / "standards.json"
REPO = Path(web.__file__).parents[3]
ETSI_STATUSES = {"recommended", "not listed", "excluded", "legacy", "not stated"}


def _standards() -> dict:
    return json.loads(STANDARDS.read_text(encoding="utf-8"))


def _algs() -> dict:
    return _standards()["algorithms"]


def test_standards_cover_every_registry_algorithm_exactly():
    from pqc_sign.algorithms import ALGORITHMS

    algs = _algs()
    assert set(algs) == {a.name for a in ALGORITHMS}
    assert len(algs) == len(ALGORITHMS)
    for e in algs.values():  # the NIST category comes from /api/algorithms, never from this file
        assert "nist_category" not in e


def test_standards_schema_sources_confidence():
    data = _standards()
    assert set(data) == {"sources", "algorithms"}
    sources = {s["id"]: s for s in data["sources"]}
    assert len(sources) == len(data["sources"])
    for s in sources.values():
        assert set(s) == {"id", "name", "url_text"}
        assert all(v.strip() for v in s.values())
        if not s["url_text"].startswith("http"):  # a repo path must exist
            assert (REPO / s["url_text"]).is_file(), s["url_text"]
    assert sources["cnsa2-vendor-summary"]["name"].lower().count("summary")
    for name, e in data["algorithms"].items():
        assert set(e) - {"project_fact"} == {"etsi_ades", "rfcs", "cnsa2", "note"}
        assert e["note"].strip()
        assert set(e["etsi_ades"]) - {"qualifier"} == {"status", "note", "source", "confidence"}
        assert isinstance(e["etsi_ades"].get("qualifier", "x"), str)
        assert e["etsi_ades"].get("qualifier", "x").strip()
        assert e["cnsa2"].get("derived", True) is True
        if "project_fact" in e:
            pf = e["project_fact"]
            assert set(pf) == {"text", "source", "confidence"}
            assert pf["source"] in sources and pf["confidence"] in {"primary", "secondary"}
        assert e["etsi_ades"]["status"] in ETSI_STATUSES
        assert set(e["cnsa2"]) - {"derived"} == {"fit", "note", "source", "confidence"}
        assert e["cnsa2"]["fit"] in {"yes", "no", "not stated"}
        for claim in (e["etsi_ades"], e["cnsa2"]):
            assert claim["note"].strip()
            assert claim["source"] in sources, (name, claim["source"])
            assert claim["confidence"] in {"primary", "secondary"}
            if claim["source"] == "cnsa2-vendor-summary":
                assert claim["confidence"] == "secondary"
        for r in e["rfcs"]:
            assert set(r) == {"number", "title", "note"}
            assert isinstance(r["number"], int) and r["title"].strip() and r["note"].strip()


def test_standards_pinned_facts():
    algs = _algs()
    assert algs["SLH-DSA-SHA2-128s"]["etsi_ades"]["status"] == "not listed"
    assert algs["SLH-DSA-SHA2-256f"]["etsi_ades"]["status"] == "recommended"
    assert algs["HashSLH-DSA-SHA2-128f"]["etsi_ades"]["status"] == "excluded"
    assert algs["RSA-2048"]["etsi_ades"]["status"] == "legacy"
    assert algs["ECDSA-P256"]["etsi_ades"]["status"] == "not stated"
    assert algs["ML-DSA-87"]["cnsa2"]["fit"] == "yes"
    assert algs["ML-DSA-44"]["cnsa2"]["fit"] == "no"
    classical_note = (
        "CNSA 2.0 requires exclusive post-quantum use (2030/2033) and specifies ML-DSA-87"
    )
    for n in ("RSA-2048", "RSA-3072", "ECDSA-P256", "ECDSA-P384"):
        cnsa = algs[n]["cnsa2"]
        assert (cnsa["fit"], cnsa["derived"]) == ("no", True), n
        assert classical_note in cnsa["note"], n
    for n in ("Hybrid-ECDSA-P256+ML-DSA-44", "Composite-ML-DSA-65-ECDSA-P256"):
        cnsa = algs[n]["cnsa2"]
        assert cnsa["fit"] == "not stated" and "derived" not in cnsa, n
        assert "exclusive post-quantum use" in cnsa["note"], n
    for n in ("SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128s", "HashSLH-DSA-SHA2-128f"):
        assert algs[n]["cnsa2"]["fit"] == "no"
    assert 10073 in {r["number"] for r in algs["Composite-ML-DSA-65-ECDSA-P256"]["rfcs"]}
    assert {9881, 9882} <= {r["number"] for r in algs["ML-DSA-65"]["rfcs"]}
    assert 9909 in {r["number"] for r in algs["HashSLH-DSA-SHA2-128f"]["rfcs"]}
    assert "not an RFC 10073" in algs["Hybrid-ECDSA-P256+ML-DSA-44"]["note"]
    assert "ETSI" in algs["Hybrid-ECDSA-P256+ML-DSA-44"]["note"]


def test_standards_composite_hybrid_and_derived_cnsa_facts():
    data = _standards()
    algs = data["algorithms"]
    comp = algs["Composite-ML-DSA-65-ECDSA-P256"]
    assert comp["project_fact"]["source"] == "project-tests"
    assert "id-MLDSA65-ECDSA-P256-SHA512" in comp["project_fact"]["text"]
    assert comp["project_fact"]["confidence"] == "primary"
    assert comp["etsi_ades"]["status"] == "not stated"
    assert "defers" in comp["etsi_ades"]["qualifier"]
    srcs = {s["id"]: s for s in data["sources"]}
    assert srcs["project-tests"]["url_text"] == "tests/test_composite.py"
    hyb = algs["Hybrid-ECDSA-P256+ML-DSA-44"]
    assert hyb["etsi_ades"]["status"] == "not stated"
    hyb_note = hyb["etsi_ades"]["note"]
    assert "ML-DSA-65" in hyb_note and "project-specific" in hyb_note
    for n in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        qualifier = algs[n]["etsi_ades"]["qualifier"]
        assert "should be used in a hybrid where acceptance requires both signatures" in qualifier
    assert "not SUF-CMA against quantum adversaries" in comp["note"]
    for n in ("ML-DSA-44", "ML-DSA-65"):
        assert algs[n]["cnsa2"]["derived"] is True
        assert "therefore" in algs[n]["cnsa2"]["note"]
    assert "derived" not in algs["ML-DSA-87"]["cnsa2"]


def test_standards_sources_are_truthful_and_free_of_private_wording():
    data = _standards()
    ids = {s["id"] for s in data["sources"]}
    assert "project-design" not in ids
    used = set()
    for e in data["algorithms"].values():
        used |= {e["etsi_ades"]["source"], e["cnsa2"]["source"]}
        used |= {e["project_fact"]["source"]} if "project_fact" in e else set()
    assert used | {"rfcs"} == ids  # rfcs entries are cited by number; no other source is unused
    for n in ("Hybrid-ECDSA-P256+ML-DSA-44", "Composite-ML-DSA-65-ECDSA-P256"):
        assert data["algorithms"][n]["etsi_ades"]["source"] == "etsi-ts-119-312"
    showcase = (REPO / "docs/design/2026-11-29-demo-showcase-design.md").read_text()
    assert "simplified, non-RFC encoding" in showcase
    assert data["algorithms"]["Hybrid-ECDSA-P256+ML-DSA-44"]["project_fact"]["source"] in ids
    assert "the report" not in STANDARDS.read_text(encoding="utf-8").lower()
    rfcs = next(s for s in data["sources"] if s["id"] == "rfcs")["url_text"]
    for rfc in ("rfc9814", "rfc10073", "rfc9909", "rfc9881", "rfc9882", "cms-composite"):
        assert rfc in rfcs


def test_view_change_cancel_goes_through_a_registered_hook():
    static = Path(web.__file__).parent / "static"
    app_js = (static / "app.js").read_text(encoding="utf-8")
    keys_js = (static / "keys.js").read_text(encoding="utf-8")
    assert "typeof cancelReset" not in app_js
    assert "onViewChange(cancelReset)" in keys_js
    assert "viewChangeHooks" in (static / "common.js").read_text(encoding="utf-8")
