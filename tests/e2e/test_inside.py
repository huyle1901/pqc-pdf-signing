"""End-to-end tests of the "Inside the algorithm" view and the two newer attack scenes.

Every assertion compares what the page shows with the JSON the page received, so the
views are checked for truthfulness, not just for rendering something.
"""

from __future__ import annotations

import io
import re

import pytest
from pypdf import PdfWriter

from ._helpers import click, hold_fetch, idle, open_demo, release_fetch, wait_held, watch

pytest.importorskip("playwright.sync_api")

PANELS = {
    "ML-DSA lab": "panel-mldsa",
    "SLH-DSA lab": "panel-slhdsa",
    "PDF anatomy": "panel-anatomy",
}


def _fmt_ms(page, ms: float) -> str:
    """The page's own fmtMs (common.js), so rounding is never re-implemented in Python."""
    return page.evaluate("v => fmtMs(v)", ms)


def _lab_idle(page, panel: str) -> None:
    page.wait_for_function(
        f"document.getElementById('{panel}').getAttribute('aria-busy') === 'false'"
    )


def _open(page, server: str, tab: str | None = None) -> None:
    page.goto(server)
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Inside the algorithm").click()
    if tab:
        page.get_by_role("tab", name=tab).click()
        _lab_idle(page, PANELS[tab])


def _submit(page, button: str, path: str, panel: str) -> dict:
    with page.expect_response(lambda r: r.url.endswith(path)) as info:
        page.get_by_role("button", name=button).click()
    data = info.value.json()
    _lab_idle(page, panel)
    return data


def _sign_mldsa(page) -> dict:
    return _submit(page, "Sign with the reference implementation", "/api/lab/mldsa", "panel-mldsa")


def _sign_slhdsa(page, algorithm: str, flip: str = "") -> dict:
    page.select_option("#slhdsa-alg", algorithm)
    page.select_option("#slhdsa-flip", flip)
    return _submit(page, "Sign with liboqs and trace", "/api/lab/slhdsa", "panel-slhdsa")


def _story_to_signed(page, server: str, algorithm: str = "ML-DSA-44") -> None:
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    click(page, "Start over")
    click(page, "Create sample contract")
    page.select_option("#algorithm", algorithm)
    click(page, "Generate Alice's key")
    click(page, "Sign as Alice")


def test_mldsa_lab_shows_gates_and_counter(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _open(page, server)
    page.select_option("#mldsa-alg", "ML-DSA-44")
    for _ in range(10):  # a rejected attempt is likely (expected 4.25 attempts), not certain
        data = _sign_mldsa(page)
        if data["attempt_count"] > 1:
            break
    assert data["attempt_count"] > 1

    rows = page.locator("#mldsa-result tr.attempt")
    assert rows.count() == data["attempt_count"] == len(data["attempts"])
    assert page.inner_text("#mldsa-count") == str(data["attempt_count"])
    assert "expected (FIPS 204): 4.25" in page.inner_text("#mldsa-result")

    order = ["z", "r0", "ct0", "hint"]
    for attempt in data["attempts"]:
        row = page.locator(f'#mldsa-result tr.attempt[data-index="{attempt["index"]}"]')
        fail_at = order.index(attempt["failed_gate"]) if attempt["failed_gate"] else None
        for i, gate in enumerate(attempt["gates"]):
            cell = row.locator(f'td[data-gate="{gate["name"]}"]')
            assert cell.locator(".gate-value").inner_text() == f"{gate['value']:,}"
            assert cell.locator(".gate-bound").inner_text().strip() == f"/ {gate['bound']:,}"
            skipped = fail_at is not None and i > fail_at
            expected = "skip" if skipped else "pass" if gate["ok"] else "fail"
            assert expected in cell.get_attribute("class")
            # state is spelled out, not shown by colour alone
            word = {"pass": "pass", "fail": "fail", "skip": "not checked"}[expected]
            assert cell.locator(".gate-state").inner_text().lower() == word
        if fail_at is not None:
            first_fail = row.locator("td.gate.fail").first
            assert first_fail.get_attribute("data-gate") == attempt["failed_gate"]
            assert "Rejected" in row.locator(".outcome").inner_text()

    last = rows.last
    assert "accepted" in last.get_attribute("class")
    assert "Accepted" in last.locator(".outcome").inner_text()
    assert page.locator("#mldsa-result tr.attempt.accepted").count() == 1

    # c~ | z | h bar: one segment per layout part, widths proportional to bytes
    segs = page.locator("#mldsa-result .bytebar .seg")
    assert segs.count() == len(data["layout"]) == 3
    for seg, part in zip(segs.all(), data["layout"], strict=True):
        grow = seg.evaluate("e => e.style.flexGrow")
        assert grow == str(part["end"] - part["start"])
    text = page.inner_text("#mldsa-result")
    assert f"{data['signature_bytes']:,} B" in text
    assert data["liboqs_verified"] is True and "✓ verifies" in text
    assert data["hedged"]["differ"] is True
    assert "two liboqs signatures of the same message differ" in text
    page.close()


def test_attempts_table_scrolls_by_keyboard(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    _open(page, server)
    _sign_mldsa(page)
    box = page.locator("#mldsa-result .table-scroll")
    assert box.get_attribute("tabindex") == "0"
    assert box.get_attribute("role") == "region"
    assert "Signing attempts" in box.get_attribute("aria-label")
    box.focus()
    assert page.evaluate("document.activeElement.classList.contains('table-scroll')")
    page.close()


def test_slhdsa_lab_path_and_flip(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _open(page, server, "SLH-DSA lab")

    data = _sign_slhdsa(page, "SLH-DSA-SHA2-128f")
    layers = page.locator("#slhdsa-result svg.hypertree g.layer")
    assert layers.count() == data["params"]["d"] == 22
    for layer in data["layers"]:
        g = page.locator(f'#slhdsa-result g.layer[data-layer="{layer["index"]}"]')
        text = g.text_content()
        assert f"tree {int(layer['tree']):,}" in text and f"leaf {layer['leaf']}" in text
    assert page.locator("#slhdsa-result g.fault").count() == 0
    assert data["valid"] is True
    assert "Valid signature" in page.inner_text("#slh-verdict")
    assert page.locator("#slhdsa-result svg .hpath").count() == 1
    assert page.locator("#slhdsa-result .bytebar .seg").count() == len(data["layout"])
    side = page.inner_text("#slhdsa-result .slh-side")
    assert _fmt_ms(page, data["sign_ms"]) in side
    assert f"{int(data['idx_tree']):,}" in side

    # flip one byte in layer 5: exactly that layer is marked, the verdict turns invalid
    data = _sign_slhdsa(page, "SLH-DSA-SHA2-128f", "layer:5")
    assert data["flip"]["target"] == "layer:5" and data["valid"] is False
    faulty = page.locator("#slhdsa-result g.layer.fault")
    assert faulty.count() == sum(not x["ok"] for x in data["layers"]) == 1
    assert faulty.get_attribute("data-layer") == "5"
    assert "fault located here" in faulty.text_content()
    assert "Invalid signature" in page.inner_text("#slh-verdict")
    assert f"byte {data['flip']['offset']:,}" in page.inner_text("#slh-verdict")
    assert page.locator("#slhdsa-result .bytebar .seg.p-fault").count() == 1

    data = _sign_slhdsa(page, "SLH-DSA-SHA2-128f", "fors")
    assert data["fors_ok"] is False
    assert "fault located here" in page.locator("#slhdsa-result g.fors.fault").text_content()
    assert page.locator("#slhdsa-result g.layer.fault").count() == 0

    # the small variant: fewer, taller trees; both runs are listed for comparison
    data = _sign_slhdsa(page, "SLH-DSA-SHA2-128s")
    assert page.locator("#slhdsa-result g.layer").count() == data["params"]["d"] == 7
    params = page.inner_text("#slhdsa-result dl.params")
    assert "h′" in params and str(data["params"]["hp"]) in params
    runs = page.locator("#slhdsa-result table.runs tbody tr")
    assert runs.count() == 2
    assert "SHA2-128s" in page.inner_text("#slhdsa-result table.runs tr.current")
    # the fault picker follows d of the selected set
    assert page.locator("#slhdsa-flip option").count() == 2 + data["params"]["d"]
    page.close()


def test_anatomy_bar_segments(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _story_to_signed(page, server)
    page.get_by_role("button", name="Inside the algorithm").click()
    with page.expect_response(lambda r: "/api/anatomy/signed" in r.url) as info:
        page.get_by_role("tab", name="PDF anatomy").click()
    data = info.value.json()
    _lab_idle(page, "panel-anatomy")
    assert page.input_value("#anatomy-doc") == "signed"
    options = page.locator("#anatomy-doc option")
    assert [o.get_attribute("value") for o in options.all()] == ["original", "signed"]

    segs = page.locator("#anatomy-result .bytebar .seg")
    assert segs.count() == len(data["segments"]) == 4
    items = page.locator("#anatomy-result ol.segments li")
    assert items.count() == len(data["segments"])
    for seg, item, s in zip(segs.all(), items.all(), data["segments"], strict=True):
        aria = seg.get_attribute("aria-label")
        assert aria.startswith(s["label"] + ": bytes ")
        assert aria.count("bytes") == 1 and aria.count(f"{s['start']:,}–") == 1
        assert re.fullmatch(rf"{re.escape(s['label'])}: bytes [\d,]+–[\d,]+, [\d.,]+ (B|MB)", aria)
        assert item.get_attribute("data-kind") == s["kind"]
        text = " ".join(item.inner_text().split())
        assert s["label"] in text and aria.split(": ", 1)[1] in text
        assert text.count("bytes") == 1
    assert page.locator("#anatomy-result .k-appended").count() == 0

    # labels appear on keyboard focus and on hover
    segs.nth(2).focus()
    tip = segs.nth(2).locator(".seg-tip")
    assert tip.is_visible() and data["segments"][2]["label"] in tip.inner_text()
    segs.nth(0).hover()
    assert segs.nth(0).locator(".seg-tip").is_visible()

    page.select_option("#anatomy-doc", "original")
    _lab_idle(page, "panel-anatomy")
    assert page.locator("#anatomy-result .bytebar .seg").count() == 1
    assert "not signed" in page.inner_text("#anatomy-result")
    page.close()


def _assert_mark(box, offset: int) -> None:
    """The byte bar in ``box`` carries one marker, labelled and placed inside its segment."""
    marks = box.locator(".bytebar .bar-mark")
    assert marks.count() == 1
    assert str(offset) in marks.first.get_attribute("aria-label").replace(",", "")
    seg = box.locator(".bytebar .seg:has(.bar-mark)")
    start, end = (
        int(v.replace(",", ""))
        for v in re.findall(r"bytes ([\d,]+)–([\d,]+)", seg.get_attribute("aria-label"))[-1]
    )
    assert start <= offset <= end
    assert box.locator("ol.segments li.mark").count() == 1


def test_tamper_offset_is_marked_on_the_byte_map(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _story_to_signed(page, server)
    with page.expect_response(lambda r: r.url.endswith("/api/tamper")) as tamper:
        click(page, "Change 1,000,000 to 9,000,000")
    offset = tamper.value.json()["offset"]
    click(page, "Verify as Bob")
    page.wait_for_selector("#verify-map .bar-mark")
    _assert_mark(page.locator("#verify-map"), offset)

    page.get_by_role("button", name="Inside the algorithm").click()
    with page.expect_response(lambda r: "/api/anatomy/tampered" in r.url) as info:
        page.get_by_role("tab", name="PDF anatomy").click()
    data = info.value.json()
    _lab_idle(page, "panel-anatomy")
    assert [m["offset"] for m in data["marks"]] == [offset]
    _assert_mark(page.locator("#anatomy-result"), offset)
    page.select_option("#anatomy-doc", "signed")
    _lab_idle(page, "panel-anatomy")
    assert page.locator("#anatomy-result .bar-mark").count() == 0
    page.close()


def test_shadow_update_scene(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _story_to_signed(page, server)
    click(page, "Verify as Bob")
    assert page.locator("#verify-map .seg").count() == 4  # signed file: no appended part

    click(page, "Shadow update as Mallory")
    assert page.get_attribute('[data-doc="shadowed"]', "aria-selected") == "true"
    page.wait_for_selector("#page-text mark.changed")
    assert "9,000,000" in page.inner_text("#page-text")
    click(page, "Verify as Bob")
    assert page.inner_text("#seal-label") == "MODIFIED AFTER SIGNING"
    assert page.get_attribute("#seal", "data-status") == "MODIFIED_AFTER_SIGNING"
    assert "Nothing added after signing" in page.inner_text("#verify-checks li.fail")
    page.wait_for_selector("#verify-map .seg.k-appended")

    # the anatomy view opens on the document shown in the story and highlights the appendix
    page.get_by_role("button", name="Inside the algorithm").click()
    with page.expect_response(lambda r: "/api/anatomy/shadowed" in r.url) as info:
        page.get_by_role("tab", name="PDF anatomy").click()
    data = info.value.json()
    _lab_idle(page, "panel-anatomy")
    assert page.input_value("#anatomy-doc") == "shadowed"
    appended = [s for s in data["segments"] if s["kind"] == "appended"]
    assert len(appended) == 1
    assert page.locator("#anatomy-result .seg.k-appended").count() == 1
    assert appended[0]["label"] in page.inner_text("#anatomy-result li.k-appended")
    assert "MODIFIED AFTER SIGNING" in page.inner_text("#anatomy-result .anatomy-note")
    page.close()


def _blank_pdf() -> bytes:
    w = PdfWriter()
    w.add_blank_page(200, 200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


def test_shadow_scene_disabled_for_uploads_without_the_amount(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    click(page, "Start over")
    page.set_input_files(
        "#upload",
        files=[{"name": "blank.pdf", "mimeType": "application/pdf", "buffer": _blank_pdf()}],
    )
    idle(page)
    page.wait_for_function("document.querySelector('[data-action=keygen]').disabled === false")
    click(page, "Generate Alice's key")
    click(page, "Sign as Alice")
    assert page.get_by_role("button", name="Shadow update as Mallory").is_disabled()
    assert page.is_visible("#shadow-hint")
    assert "sample contract" in page.inner_text("#shadow-hint")
    assert page.get_by_role("button", name="Inject a signing fault").is_enabled()
    page.close()


def test_fault_scene(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    _story_to_signed(page, server)
    before = page.evaluate("fetch('/api/state').then(r => r.json()).then(s => s.documents)")
    with page.expect_response(lambda r: r.url.endswith("/api/fault")) as info:
        page.get_by_role("button", name="Inject a signing fault").click()
    data = info.value.json()
    idle(page)
    card = page.locator("#fault-result")
    assert card.is_visible()
    text = card.inner_text()
    assert data["caught"] is True and data["written"] is False
    assert "Caught by verify-after-sign" in text
    assert "no file written" in text.lower()
    assert f"byte {data['offset']:,}" in text
    assert f"hypertree layer {data['target'].split(':')[1]}" in text
    assert data["algorithm"] in text
    assert "self-check" not in text and "mismatched" not in text
    assert card.get_attribute("title") is None  # no raw exception text in a tooltip
    after = page.evaluate("fetch('/api/state').then(r => r.json()).then(s => s.documents)")
    assert after == before  # nothing was written
    # a new contract clears the scene
    click(page, "Create sample contract")
    assert card.is_hidden()
    page.close()


def test_inside_tabs_keyboard(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    _open(page, server)
    first = page.get_by_role("tab", name="ML-DSA lab")
    assert first.get_attribute("aria-selected") == "true" and first.get_attribute("tabindex") == "0"
    first.focus()
    page.keyboard.press("ArrowRight")
    slh = page.get_by_role("tab", name="SLH-DSA lab")
    assert slh.get_attribute("aria-selected") == "true"
    assert page.evaluate("document.activeElement.id") == "tab-slhdsa"
    assert page.is_visible("#panel-slhdsa") and page.is_hidden("#panel-mldsa")
    assert first.get_attribute("tabindex") == "-1"
    page.keyboard.press("End")
    assert page.evaluate("document.activeElement.id") == "tab-anatomy"
    page.keyboard.press("ArrowRight")  # wraps around
    assert page.evaluate("document.activeElement.id") == "tab-mldsa"
    # every control of the three panels has an accessible name
    unnamed = page.evaluate(
        """() => [...document.querySelectorAll('#view-inside button, #view-inside select,'
                 + ' #view-inside input')].filter(e => !(e.labels && e.labels.length)
                 && !e.getAttribute('aria-label') && !e.textContent.trim()).map(e => e.id)"""
    )
    assert unnamed == []
    page.close()


def test_lab_error_shown_inline_and_busy_does_not_block_story(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    _open(page, server)
    page.fill("#mldsa-msg", "é" * 600)  # 1,200 bytes of UTF-8: over the 1,024-byte limit
    page.get_by_role("button", name="Sign with the reference implementation").click()
    _lab_idle(page, "panel-mldsa")
    page.wait_for_function("document.querySelector('#panel-mldsa > .error').textContent.length > 0")
    assert "too long" in page.inner_text("#panel-mldsa > .error")

    page.fill("#mldsa-msg", "hello")
    hold_fetch(page)
    page.get_by_role("button", name="Sign with the reference implementation").click()
    wait_held(page)  # the request is now provably in flight
    assert page.get_attribute("#panel-mldsa", "aria-busy") == "true"
    assert page.locator("#mldsa-form button").is_disabled()
    assert page.get_attribute("body", "aria-busy") != "true"
    release_fetch(page)
    _lab_idle(page, "panel-mldsa")
    assert page.inner_text("#panel-mldsa > .error") == ""
    assert page.locator("#mldsa-result tr.attempt").count() >= 1
    page.close()


@pytest.mark.parametrize("viewport", [(1280, 720), (390, 844)])
def test_inside_no_console_errors_no_foreign_requests(server, browser, viewport):
    width, height = viewport
    page = browser.new_page(viewport={"width": width, "height": height})
    console_errors, foreign_requests = watch(page)
    _story_to_signed(page, server, "SLH-DSA-SHA2-128f")
    click(page, "Shadow update as Mallory")
    _open(page, server)
    _sign_mldsa(page)
    page.get_by_role("tab", name="SLH-DSA lab").click()
    _sign_slhdsa(page, "SLH-DSA-SHA2-128f", "layer:3")
    _sign_slhdsa(page, "SLH-DSA-SHA2-256s")
    page.get_by_role("tab", name="PDF anatomy").click()
    _lab_idle(page, "panel-anatomy")
    page.wait_for_selector("#anatomy-result .bytebar")
    page.select_option("#anatomy-doc", "shadowed")
    _lab_idle(page, "panel-anatomy")
    for tab in PANELS:
        page.get_by_role("tab", name=tab).click()
        # no horizontal page scroll (the hypertree scrolls inside its own box)
        assert page.evaluate("document.documentElement.scrollWidth") <= width, tab
    assert console_errors == []
    assert foreign_requests == []
    page.close()


def test_reduced_motion_disables_animation(server, browser):
    def path_motion(page) -> dict:
        _open(page, server, "SLH-DSA lab")
        _sign_slhdsa(page, "SLH-DSA-SHA2-128f")
        page.get_by_role("tab", name="ML-DSA lab").click()
        _sign_mldsa(page)
        return page.evaluate(
            """() => {
                const path = getComputedStyle(document.querySelector('.hypertree .hpath'));
                const row = getComputedStyle(document.querySelector('tr.attempt'));
                return {path: path.transitionDuration, row: row.animationName};
            }"""
        )

    normal = browser.new_page()
    moving = path_motion(normal)
    assert moving["path"] != "0s" and moving["row"] == "row-in"
    normal.close()

    reduced = browser.new_page(reduced_motion="reduce")
    still = path_motion(reduced)
    assert still == {"path": "0s", "row": "none"}
    # the path is fully drawn straight away
    reduced.get_by_role("tab", name="SLH-DSA lab").click()
    offset = reduced.evaluate(
        "parseFloat(getComputedStyle(document.querySelector('.hypertree .hpath')).strokeDashoffset)"
    )
    assert offset == 0
    reduced.close()


def test_keyboard_run_keeps_focus_and_announces_summary(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    _open(page, server)
    button = page.get_by_role("button", name="Sign with the reference implementation")
    button.focus()
    with page.expect_response(lambda r: r.url.endswith("/api/lab/mldsa")) as info:
        page.keyboard.press("Enter")
    data = info.value.json()
    _lab_idle(page, "panel-mldsa")
    assert page.evaluate("document.activeElement === document.querySelector('#mldsa-form button')")
    status = page.locator("#panel-mldsa > .lab-status")
    assert status.get_attribute("role") == "status"
    assert f"accepted after {data['attempt_count']} attempt" in status.text_content()
    # the result area itself is not a live region; only the short summary is announced
    assert page.get_attribute("#mldsa-result", "aria-live") is None
    page.close()


def test_anatomy_latest_selection_wins(server, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    _story_to_signed(page, server)
    click(page, "Shadow update as Mallory")
    page.get_by_role("button", name="Inside the algorithm").click()
    page.get_by_role("tab", name="PDF anatomy").click()
    _lab_idle(page, "panel-anatomy")
    assert page.input_value("#anatomy-doc") == "shadowed"
    # the first request is held by the test and resolves after the second one
    page.evaluate(
        """() => {
            const original = window.fetch;
            let release;
            const gate = new Promise((resolve) => { release = resolve; });
            let held = false;
            window.__gateOpen = release;
            window.__served = 0;
            window.fetch = (url, ...rest) => {
                if (!url.includes('/api/anatomy/')) return original(url, ...rest);
                if (!held) {
                    held = true;
                    return gate.then(() => original(url, ...rest))
                        .finally(() => { window.__staleDone = true; });
                }
                return original(url, ...rest).finally(() => { window.__served += 1; });
            };
        }"""
    )
    page.select_option("#anatomy-doc", "signed")  # request 1: held
    page.select_option("#anatomy-doc", "original")  # request 2: goes through
    page.wait_for_function("window.__served === 1")
    page.evaluate("window.__gateOpen()")  # the stale response now arrives, after the newer one
    page.wait_for_function("window.__staleDone === true")
    _lab_idle(page, "panel-anatomy")
    assert page.input_value("#anatomy-doc") == "original"
    assert page.get_attribute("#anatomy-result", "data-role") == "original"
    assert page.locator("#anatomy-result .bytebar .seg").count() == 1
    assert page.get_attribute("#panel-anatomy", "aria-busy") == "false"
    assert page.inner_text("#panel-anatomy > .error") == ""
    page.close()


_BOXES_JS = """() => {
    const box = document.querySelector('#slhdsa-result .tree-box');
    const b = box.getBoundingClientRect();
    const texts = [...box.querySelectorAll('svg.hypertree text')].map((t) => {
        const r = t.getBoundingClientRect();
        return { text: t.textContent, left: r.left, right: r.right, top: r.top, bottom: r.bottom };
    });
    return { box: { left: b.left, right: b.right }, scrolls: box.scrollWidth > box.clientWidth,
             texts };
}"""


@pytest.mark.parametrize("size", [(1280, 720), (900, 900), (390, 844)])
def test_hypertree_labels_are_never_clipped_or_overlapping(server, browser, size):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]})
    _open(page, server, "SLH-DSA lab")
    data = _sign_slhdsa(page, "SLH-DSA-SHA2-256f", "layer:1")
    page.wait_for_selector("#slhdsa-result svg.hypertree.drawn")
    shown = page.evaluate(_BOXES_JS)
    assert shown["scrolls"] is False, "the tree box needs a horizontal scrollbar"
    texts = shown["texts"]
    assert any(
        f"tree {int(layer['tree']):,}" in t["text"] for layer in data["layers"] for t in texts
    )
    assert any("≠ PK.root" in t["text"] for t in texts)
    for t in texts:
        assert shown["box"]["left"] <= t["left"] and t["right"] <= shown["box"]["right"], t["text"]
    for i, a in enumerate(texts):
        for b in texts[i + 1 :]:
            separate = a["right"] <= b["left"] + 1 or b["right"] <= a["left"] + 1
            separate = separate or a["bottom"] <= b["top"] + 1 or b["bottom"] <= a["top"] + 1
            assert separate, (a["text"], b["text"])
    page.close()
