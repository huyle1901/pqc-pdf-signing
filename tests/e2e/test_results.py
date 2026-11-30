"""End-to-end tests of the Results view: benchmark charts and the standards panel.

Every assertion compares the page with the JSON the API serves for the same run, so the tests
hold for any result data (the repository's real runs, the FAKE sample or a synthetic run).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from _results_fixtures import _bloat, _summary, make_run

import pqc_sign.web as web
from pqc_sign.csv_schema import write_csv

from ._helpers import settle, watch

pytest.importorskip("playwright.sync_api")

SAMPLE = Path(__file__).resolve().parents[2] / "results" / "sample"
STANDARDS = json.loads(
    (Path(web.__file__).parent / "static" / "standards.json").read_text(encoding="utf-8")
)
CHARTS = ("size-speed", "bloat", "rejections", "filesize")


def _open(browser, url, size=(1440, 900)):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]})
    errors, foreign = watch(page)
    page.goto(url + "#results")
    page.wait_for_load_state("networkidle")
    _loaded(page)
    return page, errors, foreign


def _loaded(page, run_id: str | None = None) -> None:
    """Wait until the view shows a run (``run_id`` if given) and no request is in flight."""
    want = "true" if run_id is None else f"v.dataset.run === {json.dumps(run_id)}"
    page.wait_for_function(
        "(() => { const v = document.querySelector('#view-results');"
        f" return v.getAttribute('aria-busy') === 'false' && v.dataset.run && {want}; }})()"
    )


def _payload(page, url, run_id: str | None = None) -> dict:
    res = page.request.get(url + "api/results", params={"run": run_id} if run_id else None)
    assert res.ok
    return res.json()


def _marks(page, chart: str) -> list[dict]:
    return page.locator(f"#chart-{chart} .mark").evaluate_all(
        "els => els.map(e => ({...e.dataset}))"
    )


def _fmt(page, fn: str, value) -> str:
    return page.evaluate(f"v => {fn}(v)", value)


def _readout(page, chart: str) -> str:
    return page.inner_text(f"#chart-{chart} .chart-readout")


def _table_labels(page, chart: str) -> list[str]:
    toggle = page.locator(f"#chart-{chart} .table-toggle")
    if toggle.get_attribute("aria-expanded") == "false":
        toggle.click()
    assert toggle.get_attribute("aria-expanded") == "true"
    table = page.locator(f"#chart-{chart} .chart-table")
    assert table.is_visible()
    return table.locator("tbody tr").evaluate_all("rows => rows.map(r => r.dataset.label)")


def _cell(page, chart: str, row: int, col: int) -> str:
    """Text of one table cell (the table must be open: ``_table_labels`` opens it)."""
    return (
        page.locator(f"#chart-{chart} .chart-table tbody tr")
        .nth(row)
        .locator("th, td")
        .nth(col)
        .inner_text()
    )


def _expected_scatter(payload: dict, op: str = "sign") -> list[dict]:
    return [
        p
        for p in payload["size_speed"]
        if (p.get("sig_bytes") or 0) > 0 and ((p.get(op) or {}).get("median_ms") or 0) > 0
    ]


def test_results_charts_match_api(server, browser):
    page, errors, foreign = _open(browser, server)
    payload = _payload(page, server)
    assert page.locator("#view-results").get_attribute("data-run") == payload["run"]["run_id"]
    assert page.locator("#results-sample").is_hidden() is (not payload["run"]["sample"])

    # 1. size-speed map: one point per algorithm with a signature and a sign time
    points = _expected_scatter(payload)
    marks = _marks(page, "size-speed")
    assert [m["label"] for m in marks] == [p["algorithm"] for p in points]
    assert [float(m["x"]) for m in marks] == [p["sig_bytes"] for p in points]
    assert [float(m["y"]) for m in marks] == [p["sign"]["median_ms"] for p in points]
    # the table lists every algorithm of the run, also those the chart could not place
    assert _table_labels(page, "size-speed") == [p["algorithm"] for p in payload["size_speed"]]
    first = points[0]
    row = [p["algorithm"] for p in payload["size_speed"]].index(first["algorithm"])
    assert _cell(page, "size-speed", row, 3) == _fmt(page, "fmtMs", first["sign"]["median_ms"])
    page.locator("#chart-size-speed .mark").first.focus()
    text = _readout(page, "size-speed")
    assert first["algorithm"] in text
    assert _fmt(page, "fmtBytes", first["sig_bytes"]) in text
    assert _fmt(page, "fmtMs", first["sign"]["median_ms"]) in text
    # the verify toggle redraws the same points with verify times
    page.locator("#chart-size-speed [data-op=verify]").click()
    assert page.get_attribute("#chart-size-speed [data-op=verify]", "aria-pressed") == "true"
    verify = _expected_scatter(payload, "verify")
    assert [float(m["y"]) for m in _marks(page, "size-speed")] == [
        p["verify"]["median_ms"] for p in verify
    ]

    # 2. rejection histogram: one panel per parameter set, one bar per k
    sets = payload["rejections"]
    panels = page.locator("#chart-rejections .chart-panel")
    assert panels.evaluate_all("ps => ps.map(p => p.dataset.set)") == list(sets)
    marks = _marks(page, "rejections")
    rows = [(alg, r) for alg, s in sets.items() for r in s["rows"]]
    assert len(marks) == len(rows)
    for m, (alg, r) in zip(marks, rows, strict=True):
        assert m["label"] == alg and int(m["k"]) == r["k"] and int(m["count"]) == r["count"]
        assert float(m["model"]) == pytest.approx(r["model_expected_count"])
    for i, s in enumerate(sets.values()):
        head = panels.nth(i).inner_text()
        mean = page.evaluate("v => v.toFixed(2)", s["mean"])  # the page's own rounding
        expected = page.evaluate("v => fmtNum(v, 4)", s["expected"])
        assert f"mean {mean} vs FIPS 204 expected {expected}" in head
    assert sets[next(iter(sets))]["model"] in page.inner_text("#chart-rejections")
    assert len(_table_labels(page, "rejections")) == len(marks)
    first_alg, first_set = next(iter(sets.items()))
    assert _cell(page, "rejections", 0, 0) == first_alg
    assert _cell(page, "rejections", 0, 2) == _fmt(page, "fmtInt", first_set["rows"][0]["count"])

    # 3. document-size impact: one bar per algorithm and mode in each file-size panel
    sign_rows = [f for f in payload["filesize"] if f["operation"] == "sign"]
    marks = _marks(page, "filesize")
    assert sorted((m["file"], m["label"], float(m["total"])) for m in marks) == sorted(
        (f["file_label"], f"{f['algorithm']} · {f['mode']}", f["t_total_ms"]) for f in sign_rows
    )
    assert len(_table_labels(page, "filesize")) == len(marks)
    assert _cell(page, "filesize", 0, 2) == _fmt(page, "fmtMs", float(marks[0]["total"]))
    # each bar is drawn to the median total and split by the median hashing share
    bars = page.locator("#chart-filesize .chart-panel").evaluate_all(
        """ps => ps.map(p => [...p.querySelectorAll('.mark')].map(m => {
          const r = [...m.querySelectorAll('rect.shape:not(.part-read)')].map(e => e.getBBox());
          const hash = m.querySelector('rect.part-hash');
          return {total: +m.dataset.total, share: m.dataset.share,
                  len: Math.max(...r.map(b => b.x + b.width)) - Math.min(...r.map(b => b.x)),
                  hash: hash ? hash.getBBox().width : 0};
        }))"""
    )
    for panel in bars:
        longest = max(panel, key=lambda b: b["total"])  # tiny bars get a 1 px minimum width
        scale = longest["len"] / longest["total"]
        for b in panel:
            assert b["len"] == pytest.approx(b["total"] * scale, abs=1.5)
            if b["share"] not in ("", "null", None):
                assert b["hash"] == pytest.approx(b["len"] * float(b["share"]), abs=1.5)
    by_name = {(f["file_label"], f"{f['algorithm']} · {f['mode']}"): f for f in sign_rows}
    page.locator("#chart-filesize .mark").first.focus()
    first = _marks(page, "filesize")[0]
    row = by_name[(first["file"], first["label"])]
    text = _readout(page, "filesize")
    assert f"median total {_fmt(page, 'fmtMs', row['t_total_ms'])}" in text
    if row["hash_share"] is not None:
        pct = page.evaluate("v => (v * 100).toFixed(1)", row["hash_share"])
        assert f"hashing is a median {pct}% of each signing" in text

    # 4. PDF growth: base64 and binary bar per algorithm for the selected input file
    file = page.input_value("#bloat-file")
    rows = [b for b in payload["bloat"] if b["input_file"] == file]
    marks = _marks(page, "bloat")
    assert [(m["label"], m["encoding"], int(m["added"])) for m in marks] == [
        (b["algorithm"], b["encoding"], b["added_bytes"]) for b in rows
    ]
    assert _table_labels(page, "bloat") == [m["label"] for m in marks]
    assert _cell(page, "bloat", 0, 2) == _fmt(page, "plusBytes", rows[0]["added_bytes"])

    # run header and the algorithms the run lacks
    meta = page.inner_text("#run-meta")
    assert payload["run"]["run_id"] in meta
    for alg in payload["missing_algorithms"]:
        assert alg in page.inner_text("#run-missing")
    # nothing in the charts is drawn from a non-finite number
    svg = page.locator("#view-results svg").evaluate_all("els => els.map(e => e.outerHTML)")
    assert svg and not any("NaN" in s or "Infinity" in s for s in svg)
    assert errors == [] and foreign == []
    page.close()


def _sample_only(tmp_path) -> Path:
    shutil.copytree(SAMPLE, tmp_path / "sample", ignore=shutil.ignore_patterns("figures"))
    return tmp_path


def test_sample_banner_when_only_sample(results_server, browser, tmp_path):
    url = results_server(_sample_only(tmp_path))
    page, errors, foreign = _open(browser, url)
    assert page.locator("#view-results").get_attribute("data-run") == "sample"
    banner = page.locator("#results-sample")
    assert banner.is_visible()
    assert "SAMPLE DATA — not measurements" in banner.inner_text()
    for chart in CHARTS:
        badge = page.locator(f"#chart-{chart} .chart-sample")
        assert badge.is_visible(), chart
        assert "SAMPLE DATA" in badge.inner_text()
    assert "sample" in page.locator("#results-run option").first.inner_text().lower()
    assert errors == [] and foreign == []
    page.close()


def test_renamed_sample_copy_with_env_json_still_shows_the_banner(
    results_server, browser, tmp_path
):
    shutil.copytree(SAMPLE, tmp_path / "my-copy", ignore=shutil.ignore_patterns("figures"))
    (tmp_path / "my-copy" / "env.json").write_text(
        json.dumps(
            {
                "timestamp_utc": "2026-12-01T00:00:00Z",
                "profile": {"name": "full"},
                "completed": True,
            }
        )
    )
    page, errors, foreign = _open(browser, results_server(tmp_path))
    assert page.locator("#view-results").get_attribute("data-run") == "my-copy"
    assert "SAMPLE DATA — not measurements" in page.inner_text("#results-sample")
    assert "SAMPLE DATA" in page.inner_text("#chart-size-speed .chart-sample")
    assert errors == [] and foreign == []
    page.close()


def test_run_picker_switches_data(results_server, browser, tmp_path):
    make_run(tmp_path, "run-new", created="2026-11-12T01:00:00Z")
    make_run(
        tmp_path,
        "run-old",
        created="2026-11-10T01:00:00Z",
        algs={"ECDSA-P256": "classical", "ML-DSA-87": "ml-dsa"},
    )
    _sample_only(tmp_path)
    url = results_server(tmp_path)
    page, errors, foreign = _open(browser, url)
    options = page.locator("#results-run option").evaluate_all("os => os.map(o => o.value)")
    assert options == ["run-new", "run-old", "sample"]
    assert page.input_value("#results-run") == "run-new"
    page.select_option("#results-run", "run-old")
    _loaded(page, "run-old")
    old = _payload(page, url, "run-old")
    assert [m["label"] for m in _marks(page, "size-speed")] == [
        p["algorithm"] for p in _expected_scatter(old)
    ]
    assert "run-old" in page.inner_text("#run-meta")
    assert page.locator("#results-sample").is_hidden()

    # latest request wins: a slow answer for an earlier choice never replaces a later one
    held = []
    page.route("**/api/results?run=sample", lambda route: held.append(route))
    page.select_option("#results-run", "sample")
    page.wait_for_function(
        "document.querySelector('#view-results').getAttribute('aria-busy') === 'true'"
    )
    page.select_option("#results-run", "run-new")
    _loaded(page, "run-new")
    assert len(held) == 1
    with page.expect_response("**/api/results?run=sample"):
        held[0].continue_()  # the stale answer arrives last
    page.evaluate("() => new Promise(r => requestAnimationFrame(() => setTimeout(r)))")
    assert page.locator("#view-results").get_attribute("data-run") == "run-new"
    assert page.locator("#results-sample").is_hidden()
    assert page.input_value("#results-run") == "run-new"
    assert errors == [] and foreign == []
    page.close()


def test_scatter_readout_shows_a_decimal_mean_signature_size(results_server, browser, tmp_path):
    make_run(tmp_path, "run", algs={"ECDSA-P256": "classical"}, sig={"ECDSA-P256": (70.6, 70, 72)})
    page, errors, foreign = _open(browser, results_server(tmp_path))
    page.locator("#chart-size-speed .mark").first.focus()
    assert "mean 70.6 B (range 70–72 B)" in _readout(page, "size-speed")
    page.locator("#chart-size-speed .table-toggle").click()
    assert "70.6 B (70–72)" in page.inner_text("#chart-size-speed .chart-table")
    assert errors == [] and foreign == []
    page.close()


def test_standards_panel_rows_match_json(server, browser):
    page, errors, foreign = _open(browser, server)
    registry = page.request.get(server + "api/algorithms").json()["algorithms"]
    algs = STANDARDS["algorithms"]
    rows = page.locator("#standards-table tbody tr")
    assert rows.evaluate_all("rs => rs.map(r => r.dataset.alg)") == [a["name"] for a in registry]
    for i, a in enumerate(registry):
        fact = algs[a["name"]]
        row = rows.nth(i)
        assert row.locator("td.etsi .chip").inner_text().strip() == fact["etsi_ades"]["status"]
        rfcs = row.locator("td.rfcs").inner_text()
        for rfc in fact["rfcs"]:
            assert f"RFC {rfc['number']}" in rfcs
        cnsa = row.locator("td.cnsa").inner_text()
        assert fact["cnsa2"]["fit"] in cnsa
        assert ("derived" in cnsa) is bool(fact["cnsa2"].get("derived"))
        text = row.inner_text()
        level = a["nist_level"]
        assert (f"NIST category {level}" if level is not None else "no NIST category") in text
        assert fact["note"] in text
        for part in ("etsi_ades", "cnsa2"):
            assert fact[part]["confidence"] in text
        if "qualifier" in fact["etsi_ades"]:
            assert fact["etsi_ades"]["qualifier"] in text
        if "project_fact" in fact:
            assert fact["project_fact"]["text"] in text
    # family markers take their colour from the payload palette
    registry_res = page.request.get(server + "api/algorithms").json()
    palette = registry_res["families"]
    assert "families" not in _payload(page, server)
    dots = page.locator("#standards-table tbody tr").evaluate_all(
        "rs => rs.map(r => [r.dataset.family, getComputedStyle(r.querySelector('.fam-dot'))"
        ".backgroundColor])"
    )
    for family, colour in dots:
        want = palette[family].lstrip("#")
        assert colour == "rgb({}, {}, {})".format(*(int(want[i : i + 2], 16) for i in (0, 2, 4)))
    sources = page.inner_text("#standards-sources")
    for s in STANDARDS["sources"]:
        assert s["name"] in sources and s["url_text"] in sources

    # the family filter keeps only that family's rows
    page.locator("#standards button[data-family=ml-dsa]").click()
    assert page.get_attribute("#standards button[data-family=ml-dsa]", "aria-pressed") == "true"
    shown = page.locator("#standards-table tbody tr:visible")
    assert shown.evaluate_all("rs => rs.map(r => r.dataset.alg)") == [
        a["name"] for a in registry if a["family"] == "ml-dsa"
    ]
    page.locator("#standards button[data-family=all]").click()
    assert page.locator("#standards-table tbody tr:visible").count() == len(registry)
    assert errors == [] and foreign == []
    page.close()


def _tab_to(page, selector: str) -> None:
    for _ in range(80):
        page.keyboard.press("Tab")
        if page.evaluate(f"document.activeElement.matches({json.dumps(selector)})"):
            return
    raise AssertionError(f"could not Tab to {selector}")


def test_results_keyboard_readout(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    errors, foreign = watch(page)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    page.keyboard.press("b")
    assert page.evaluate("document.activeElement.id") == "results-title"
    assert page.evaluate("location.hash") == "#results"
    _loaded(page)
    points = _expected_scatter(_payload(page, server))
    _tab_to(page, "#chart-size-speed .mark")
    # one tab stop per chart: the marks are reached with the arrow keys
    assert page.locator("#chart-size-speed .mark[tabindex='0']").count() == 1
    readout = page.locator("#chart-size-speed .chart-readout")
    # a focused mark announces itself through its own label; the readout is not a live region
    assert readout.get_attribute("aria-live") is None
    assert page.get_attribute("#chart-size-speed .mark[tabindex='0']", "aria-label") == (
        readout.inner_text()
    )
    assert points[0]["algorithm"] in readout.inner_text()
    page.keyboard.press("ArrowRight")
    assert page.evaluate("document.activeElement.dataset.label") == points[1]["algorithm"]
    assert points[1]["algorithm"] in readout.inner_text()
    assert _fmt(page, "fmtMs", points[1]["sign"]["median_ms"]) in readout.inner_text()
    page.keyboard.press("End")
    assert points[-1]["algorithm"] in readout.inner_text()
    page.keyboard.press("Home")
    assert page.evaluate("document.activeElement.dataset.label") == points[0]["algorithm"]
    # the next Tab leaves the chart instead of walking through every point
    page.keyboard.press("Tab")
    assert not page.evaluate("document.activeElement.classList.contains('mark')")
    assert errors == [] and foreign == []
    page.close()


def test_missing_rejections_shows_empty_state(results_server, browser, tmp_path):
    make_run(tmp_path, "full", created="2026-11-10T01:00:00Z")
    make_run(
        tmp_path, "partial", created="2026-11-12T01:00:00Z", skip=["exp1_mldsa_rejections.csv"]
    )
    # a zero time cannot sit on a log scale: it is left out, and the chart says so
    rows = _summary("partial", {"RSA-2048": "classical", "ML-DSA-44": "ml-dsa"})
    for r in rows:
        if r["algorithm"] == "RSA-2048" and r["operation"] == "sign":
            r["median_ms"] = 0.0
    write_csv(tmp_path / "partial" / "exp1_summary.csv", rows)
    # a growth row without a value is shown as a dash, never as "+–"
    bloat = _bloat("partial")
    bloat[1]["added_bytes"] = None
    bloat[1]["bloat_pct"] = None
    write_csv(tmp_path / "partial" / "exp3_pdf_bloat.csv", bloat)
    url = results_server(tmp_path)
    page, errors, foreign = _open(browser, url)
    assert page.locator("#view-results").get_attribute("data-run") == "full"
    page.select_option("#results-run", "partial")
    _loaded(page, "partial")
    chart = page.locator("#chart-rejections")
    assert chart.locator(".mark").count() == 0
    empty = chart.locator(".chart-empty")
    assert empty.is_visible() and "exp1_mldsa_rejections.csv" in empty.inner_text()
    assert chart.locator(".table-toggle").is_disabled()
    assert "exp1_mldsa_rejections.csv" in page.inner_text("#run-missing")
    assert [m["label"] for m in _marks(page, "size-speed")] == ["ML-DSA-44"]
    growth = page.locator("#chart-bloat")
    assert growth.locator(".mark").count() == 1
    assert "binary" in growth.locator(".chart-note").inner_text()
    _table_labels(page, "bloat")
    assert "+–" not in growth.inner_text()
    note = page.inner_text("#chart-size-speed .chart-note")
    assert "RSA-2048" in note and "log scale" in note
    assert errors == [] and foreign == []
    page.close()


def test_malformed_run_shows_the_error(results_server, browser, tmp_path):
    make_run(tmp_path, "good", created="2026-11-10T01:00:00Z")
    bad = make_run(tmp_path, "bad", created="2026-11-09T01:00:00Z")
    text = (bad / "exp1_mldsa_rejections.csv").read_text(encoding="utf-8")
    (bad / "exp1_mldsa_rejections.csv").write_text(text.replace(",1,", ",x,", 1))
    url = results_server(tmp_path)
    page, _, foreign = _open(browser, url)
    page.select_option("#results-run", "bad")
    page.wait_for_function("document.querySelector('#results-error').textContent !== ''")
    assert "exp1_mldsa_rejections.csv" in page.inner_text("#results-error")
    assert page.locator("#view-results .mark").count() == 0
    assert page.locator("#view-results").get_attribute("aria-busy") == "false"
    assert foreign == []
    page.close()


@pytest.mark.parametrize("size", [(390, 844), (1280, 720), (1440, 900)])
def test_results_fit_the_viewport_width(server, browser, size):
    page, errors, _ = _open(browser, server, size)
    settle(page)
    overflow = page.evaluate("document.documentElement.scrollWidth - innerWidth")
    assert overflow <= 0
    cue = page.locator("#standards .scroll-cue")
    assert cue.is_visible() is (size[0] < 1100)
    if cue.is_visible():
        assert "Scroll sideways" in cue.inner_text()
    widths = page.locator("#view-results svg").evaluate_all(
        "els => els.map(e => e.getBoundingClientRect().right)"
    )
    assert widths and max(widths) <= size[0]
    assert errors == []
    page.close()


def test_readout_survives_a_redraw_and_follows_the_new_data(server, browser):
    page, errors, foreign = _open(browser, server)
    points = _expected_scatter(_payload(page, server))
    page.locator("#chart-size-speed .mark").first.focus()
    assert "median signing" in _readout(page, "size-speed")
    page.locator("#chart-size-speed [data-op=verify]").click()  # redraws the chart
    text = _readout(page, "size-speed")
    assert points[0]["algorithm"] in text and "median verification" in text
    assert page.locator("#chart-size-speed .mark.active").count() == 1
    assert errors == [] and foreign == []
    page.close()


def test_tables_list_marks_the_chart_could_not_draw(results_server, browser, tmp_path):
    make_run(tmp_path, "run")
    rows = _summary("run", {"RSA-2048": "classical", "ML-DSA-44": "ml-dsa"})
    for r in rows:
        if r["algorithm"] == "RSA-2048" and r["operation"] == "sign":
            r["median_ms"] = None
    write_csv(tmp_path / "run" / "exp1_summary.csv", rows)
    bloat = _bloat("run")
    bloat[1]["added_bytes"] = None
    bloat[1]["bloat_pct"] = None
    write_csv(tmp_path / "run" / "exp3_pdf_bloat.csv", bloat)
    page, errors, foreign = _open(browser, results_server(tmp_path))
    assert [m["label"] for m in _marks(page, "size-speed")] == ["ML-DSA-44"]
    assert _table_labels(page, "size-speed") == ["RSA-2048", "ML-DSA-44"]
    assert _cell(page, "size-speed", 0, 3) == "–"
    assert len(_table_labels(page, "bloat")) == 2
    assert _cell(page, "bloat", 1, 2) == "–"
    assert errors == [] and foreign == []
    page.close()


def test_runs_list_failure_is_retried_on_the_next_visit(results_server, browser, tmp_path):
    make_run(tmp_path, "run")
    url = results_server(tmp_path)
    page = browser.new_page()
    errors, _ = watch(page)
    page.route("**/api/results/runs", lambda route: route.abort())
    page.goto(url + "#results")
    page.wait_for_function("document.querySelector('#results-error').textContent !== ''")
    assert "Could not list" in page.inner_text("#results-error")
    page.unroute("**/api/results/runs")
    page.evaluate("location.hash = '#whynow'")
    page.wait_for_function("document.querySelector('#view-results').hidden")
    page.evaluate("location.hash = '#results'")
    _loaded(page, "run")
    assert page.inner_text("#results-error") == ""
    assert page.locator("#chart-size-speed .mark").count() > 0
    page.close()


def test_filesize_text_names_the_sizes_in_the_run_and_the_hashing_share(
    results_server, browser, tmp_path
):
    make_run(tmp_path, "run")  # one panel (100KB), pure mode: no separate application hashing
    page, errors, foreign = _open(browser, results_server(tmp_path))
    summary = page.inner_text("#chart-filesize .chart-summary")
    assert "100KB" in summary and "5 MB" not in summary and "50 MB" not in summary
    assert "application hashing" in summary
    page.locator("#chart-filesize .mark").first.focus()
    assert "no separate application hashing" in _readout(page, "filesize")
    page.locator("#chart-filesize .table-toggle").click()
    assert "Median application-hashing share" in page.inner_text("#chart-filesize .chart-table")
    assert errors == [] and foreign == []
    page.close()


def test_not_completed_run_says_why_in_picker_and_header(results_server, browser, tmp_path):
    d = make_run(tmp_path, "unfinished")
    env = json.loads((d / "env.json").read_text())
    env["completed"] = False
    (d / "env.json").write_text(json.dumps(env))
    page, errors, foreign = _open(browser, results_server(tmp_path))
    reason = "run not completed (env.json completed is not true)"
    assert reason in page.locator("#results-run option").first.inner_text()
    assert reason in page.inner_text("#run-missing")
    assert errors == [] and foreign == []
    page.close()


def test_readout_follows_its_mark_when_marks_before_it_drop_out(results_server, browser, tmp_path):
    make_run(tmp_path, "run")
    rows = _summary("run", {"RSA-2048": "classical", "ML-DSA-44": "ml-dsa"})
    for r in rows:
        if r["algorithm"] == "RSA-2048" and r["operation"] == "verify":
            r["median_ms"] = None  # RSA-2048 cannot be drawn in the verify view
    write_csv(tmp_path / "run" / "exp1_summary.csv", rows)
    page, errors, foreign = _open(browser, results_server(tmp_path))
    page.locator("#chart-size-speed .mark[data-label='ML-DSA-44']").focus()
    page.locator("#chart-size-speed [data-op=verify]").click()
    text = _readout(page, "size-speed")
    assert text.startswith("ML-DSA-44") and "median verification" in text
    assert errors == [] and foreign == []
    page.close()


def test_standards_failure_is_retried_on_the_next_visit(results_server, browser, tmp_path):
    make_run(tmp_path, "run")
    page = browser.new_page()
    page.route("**/standards.json", lambda route: route.abort())
    page.goto(results_server(tmp_path) + "#results")
    page.wait_for_function("document.querySelector('#standards-error').textContent !== ''")
    page.unroute("**/standards.json")
    page.evaluate("location.hash = '#whynow'")
    page.wait_for_function("document.querySelector('#view-results').hidden")
    page.evaluate("location.hash = '#results'")
    page.wait_for_function("document.querySelectorAll('#standards-table tbody tr').length > 0")
    assert page.inner_text("#standards-error") == ""
    page.close()


def _label_boxes(page) -> list[dict]:
    return page.locator("#chart-size-speed .point-label").evaluate_all(
        "els => els.map(e => { const b = e.getBoundingClientRect();"
        " return {t: e.textContent, x0: b.left, y0: b.top, x1: b.right, y1: b.bottom}; })"
    )


def _assert_every_mark_labelled(page) -> None:
    n_marks = page.locator("#chart-size-speed .mark").count()
    boxes = _label_boxes(page)
    assert n_marks > 0
    assert len(boxes) == n_marks, f"{len(boxes)} labels for {n_marks} marks"
    for i, a in enumerate(boxes):
        for b in boxes[i + 1 :]:
            apart = a["x1"] <= b["x0"] + 1 or b["x1"] <= a["x0"] + 1
            apart = apart or a["y1"] <= b["y0"] + 1 or b["y1"] <= a["y0"] + 1
            assert apart, f"labels overlap: {a['t']} / {b['t']}"


@pytest.mark.parametrize("size", [(1280, 720), (1440, 900), (1920, 1080), (1024, 768)])
def test_every_scatter_mark_has_a_label_on_the_newest_real_run(server, browser, size):
    page, errors, foreign = _open(browser, server, size)
    _assert_every_mark_labelled(page)
    assert errors == [] and foreign == []
    page.close()


def test_crowded_scatter_still_labels_every_mark(results_server, browser, tmp_path):
    algs = {f"Crowded-Algorithm-{i}": "ml-dsa" for i in range(12)}
    d = make_run(tmp_path, "run", algs=algs)
    rows = _summary("run", algs)
    for r in rows:  # nearly identical coordinates for every algorithm
        r["mean_ms"] = 2.0 + 0.001 * int(r["algorithm"].rsplit("-", 1)[1])
        if r["operation"] == "sign":
            r["sig_bytes"] = 2420 + int(r["algorithm"].rsplit("-", 1)[1])
    write_csv(d / "exp1_summary.csv", rows)
    for size in ((1280, 720), (1920, 1080)):
        page, errors, foreign = _open(browser, results_server(tmp_path), size)
        _assert_every_mark_labelled(page)
        assert errors == [] and foreign == []
        page.close()
