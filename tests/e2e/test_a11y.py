"""Accessibility checks of the demo UI: keyboard reach of every control and the report drawer."""

from __future__ import annotations

import pytest

from ._helpers import idle, open_demo

pytest.importorskip("playwright.sync_api")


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
