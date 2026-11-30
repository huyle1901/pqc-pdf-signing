"""Accessibility checks of the demo UI: an axe-core audit of every view, keyboard reach of the
controls, and the verdict motion under reduced motion.

axe-core is bundled with axe-playwright-python and injected into the page, so the audit runs
offline (the test asserts that no request leaves the local server).
"""

from __future__ import annotations

import pytest

from ._helpers import click, idle, open_demo, settle, watch

pytest.importorskip("playwright.sync_api")
axe_sync = pytest.importorskip("axe_playwright_python.sync_playwright")

BLOCKING = {"serious", "critical"}


def _page(browser, server, size=(1280, 720), **kwargs):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]}, **kwargs)
    page.request.post(server + "api/reset")
    return page


def _signed(page, server) -> None:
    """Contract, key and signature through the API (fast set-up for views that need a document)."""
    for path, body in (
        ("api/contract", None),
        ("api/keygen", {"algorithm": "ML-DSA-65"}),
        ("api/sign", {"encoding": "base64"}),
    ):
        assert page.request.post(server + path, data=body).ok


def test_page_text_is_keyboard_scrollable(server, browser):
    page = _page(browser, server)
    _signed(page, server)
    page.goto(server + "#demo")
    page.wait_for_load_state("networkidle")
    text = page.locator("#page-text")
    text.wait_for()
    assert text.get_attribute("tabindex") == "0"
    assert text.get_attribute("aria-label")
    text.focus()
    assert page.evaluate("document.activeElement.id") == "page-text"
    page.close()


def test_compare_sort_headers_are_buttons(server, browser):
    page = _page(browser, server)
    _signed(page, server)
    page.goto(server + "#compare")
    page.wait_for_load_state("networkidle")
    page.get_by_role("button", name="Run comparison").click()
    idle(page)
    header = page.locator('th[data-sort="sig_bytes"]')
    page.get_by_role("button", name="Signature size").focus()
    page.keyboard.press("Enter")
    assert header.get_attribute("aria-sort") == "ascending"
    page.keyboard.press("Space")
    assert header.get_attribute("aria-sort") == "descending"
    page.close()


def test_report_drawer_can_be_closed_in_stage(server, browser):
    page = _page(browser, server)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    # outside stage mode the report is always on screen: no toggle, no close button
    assert page.locator("#report-toggle").is_hidden()
    assert page.locator("#report-close").is_hidden()
    page.keyboard.press("s")
    page.get_by_role("button", name="Show report").click()
    assert page.locator(".report").is_visible()
    assert page.evaluate("document.activeElement.id") == "report-close"
    page.get_by_role("button", name="Close report").click()  # a real click: nothing covers it
    assert page.locator(".report").is_hidden()
    assert page.get_attribute("#report-toggle", "aria-expanded") == "false"
    assert page.evaluate("document.activeElement.id") == "report-toggle"
    page.keyboard.press("s")
    page.close()


def _lab_idle(page, panel: str) -> None:
    page.wait_for_function(
        f"document.getElementById('{panel}').getAttribute('aria-busy') === 'false'"
    )


def _to_valid(page, server) -> None:
    _signed(page, server)
    page.goto(server + "#demo")
    page.wait_for_load_state("networkidle")
    page.get_by_role("tab", name="Signed").click()
    click(page, "Verify as Bob")
    page.wait_for_function("document.querySelector('#seal-label').textContent === 'VALID'")


def _inside_tab(page, server, tab: str) -> None:
    _signed(page, server)
    page.goto(server + "#inside")
    page.wait_for_load_state("networkidle")
    if tab == "mldsa":
        page.get_by_role("button", name="Sign with the reference implementation").click()
        _lab_idle(page, "panel-mldsa")
    elif tab == "slhdsa":
        page.get_by_role("tab", name="SLH-DSA lab").click()
        page.select_option("#slhdsa-flip", "layer:0")  # the fault styling is audited too
        page.get_by_role("button", name="Sign with liboqs and trace").click()
        _lab_idle(page, "panel-slhdsa")
    else:
        page.get_by_role("tab", name="PDF anatomy").click()
        _lab_idle(page, "panel-anatomy")
        page.wait_for_selector("#anatomy-result .bytebar")


def _prepare(page, server, view: str) -> None:
    if view == "whynow":
        page.goto(server)
        page.wait_for_load_state("networkidle")
        page.wait_for_selector("#view-whynow .tl-entry")
    elif view == "demo-valid":
        _to_valid(page, server)
    elif view == "compare":
        _signed(page, server)
        page.goto(server + "#compare")
        page.wait_for_load_state("networkidle")
        click(page, "Run comparison")
        page.wait_for_selector("#compare-table tbody tr")
    elif view.startswith("inside-"):
        _inside_tab(page, server, view.removeprefix("inside-"))
    elif view.startswith("results"):
        page.goto(server + "#results")
        page.wait_for_load_state("networkidle")
        page.wait_for_function(
            "document.querySelector('#view-results').getAttribute('aria-busy') === 'false'"
            " && document.querySelector('#view-results').dataset.run"
        )
        if view == "results-tables":
            for toggle in page.locator("#view-results .table-toggle:enabled").all():
                toggle.click()
            page.locator("#chart-size-speed .mark").first.focus()
        elif view == "results-stage":
            page.keyboard.press("s")
    elif view == "stage":
        _to_valid(page, server)
        page.keyboard.press("s")
        page.get_by_role("button", name="Show report").click()
    settle(page)


VIEWS = [
    "whynow",
    "demo-valid",
    "compare",
    "inside-mldsa",
    "inside-slhdsa",
    "inside-anatomy",
    "results",
    "results-tables",
    "results-stage",
    "stage",
]


@pytest.mark.parametrize("view", VIEWS)
def test_axe_no_serious_violations(server, browser, view):
    page = _page(browser, server)
    errors, foreign = watch(page)
    _prepare(page, server, view)
    results = axe_sync.Axe().run(page)
    blocking = [v for v in results.response["violations"] if v["impact"] in BLOCKING]
    assert not blocking, results.generate_report()
    assert errors == [] and foreign == []
    page.close()


def test_single_main_landmark(server, browser):
    page = _page(browser, server)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    assert page.locator("main").count() == 1
    for view in ("whynow", "demo", "compare", "inside", "results"):
        section = page.locator(f"main > #view-{view}")
        assert section.count() == 1
        assert section.get_attribute("aria-label") or section.get_attribute("aria-labelledby")
    page.close()


def _motion(page) -> dict:
    """Computed animation of the seal and each check while the verdict motion class is set."""
    return page.evaluate(
        """() => {
          document.querySelector('#view-demo').classList.add('stamp');
          const name = (n) => getComputedStyle(n).animationName;
          return {seal: name(document.querySelector('#seal')),
                  checks: [...document.querySelectorAll('#verify-checks li')].map(name)};
        }"""
    )


def test_verdict_motion_respects_reduced_motion(server, browser):
    page = _page(browser, server)
    _to_valid(page, server)
    # Verifying sets the motion class on the demo view, and removes it once the motion is over.
    page.wait_for_function("!document.querySelector('#view-demo').classList.contains('stamp')")
    click(page, "Verify as Bob")
    page.wait_for_function("document.querySelector('#view-demo').classList.contains('stamp')")
    page.wait_for_function("!document.querySelector('#view-demo').classList.contains('stamp')")
    moving = _motion(page)
    assert moving["seal"] == "stamp"
    assert moving["checks"] == ["check-in"] * 3
    page.close()

    still = _page(browser, server, reduced_motion="reduce")
    _to_valid(still, server)
    motion = _motion(still)
    assert motion["seal"] == "none"
    assert motion["checks"] == ["none"] * 3
    still.close()


def test_stage_toggle_shows_pressed_state(server, browser):
    page = _page(browser, server)
    page.goto(server + "#demo")
    page.wait_for_load_state("networkidle")
    toggle = page.locator("#stage-toggle")
    background = "e => getComputedStyle(e).backgroundColor"
    page.mouse.move(0, 0)  # no hover on either reading
    assert toggle.get_attribute("aria-pressed") == "false"
    off = toggle.evaluate(background)
    page.keyboard.press("s")
    assert toggle.get_attribute("aria-pressed") == "true"
    settle(page)  # buttons ease their colours (120 ms)
    page.wait_for_function("document.getAnimations().length === 0")
    on = toggle.evaluate(background)
    assert on != off
    assert on == page.evaluate(
        "getComputedStyle(document.querySelector('.view-tab[aria-pressed=true]')).backgroundColor"
    )
    page.keyboard.press("s")
    page.close()
