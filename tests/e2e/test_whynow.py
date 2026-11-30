"""End-to-end tests of the opening "Why now" timeline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import pqc_sign.web as web

from ._helpers import watch

pytest.importorskip("playwright.sync_api")

ENTRIES = json.loads(
    (Path(web.__file__).parent / "static" / "whynow.json").read_text(encoding="utf-8")
)


def _load(browser, server):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    errors, foreign = watch(page)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    return page, errors, foreign


def test_whynow_renders_every_entry(server, browser):
    page, errors, foreign = _load(browser, server)
    rows = page.locator("#view-whynow .tl-entry")
    assert rows.count() == len(ENTRIES)
    assert [t.strip() for t in rows.locator(".tl-title").all_inner_texts()] == [
        e["title"] for e in ENTRIES
    ]
    assert [t.strip() for t in rows.locator(".tl-source cite").all_inner_texts()] == [
        e["source"]["id_or_url_text"] for e in ENTRIES
    ]
    assert rows.locator(".tl-tag").count() == sum(e["confidence"] == "secondary" for e in ENTRIES)
    years = page.locator("#view-whynow .tl-year > h3").all_inner_texts()
    assert years == sorted({e["date"][:4] for e in ENTRIES})
    assert page.locator("#view-whynow ol.timeline").count() == 1
    assert page.locator("#view-whynow a[href]").count() == 0
    assert errors == [] and foreign == []
    page.close()


def test_whynow_is_default_and_nav_works(server, browser):
    page, errors, foreign = _load(browser, server)
    assert page.locator("#view-whynow").is_visible()
    assert page.locator("#view-demo").is_hidden()
    nav = page.get_by_role("button", name="Why now")
    assert nav.get_attribute("aria-pressed") == "true"
    page.get_by_role("button", name="Live demo").click()
    assert page.locator("#view-demo").is_visible() and page.locator("#view-whynow").is_hidden()
    nav.click()
    assert page.locator("#view-whynow").is_visible() and page.locator("#view-demo").is_hidden()
    page.get_by_role("button", name="Start the demo").click()
    assert page.locator("#view-demo").is_visible()
    assert page.get_by_role("button", name="Live demo").get_attribute("aria-pressed") == "true"
    assert errors == [] and foreign == []
    page.close()


def test_view_is_kept_in_the_url(server, browser):
    page, errors, foreign = _load(browser, server)
    page.get_by_role("button", name="Live demo").click()
    assert page.url.endswith("#demo")
    page.reload()
    page.wait_for_load_state("networkidle")
    assert page.locator("#view-demo").is_visible() and page.locator("#view-whynow").is_hidden()
    page.get_by_role("button", name="Compare algorithms").click()
    assert page.locator("#view-compare").is_visible()
    page.go_back()
    assert page.locator("#view-demo").is_visible() and page.locator("#view-compare").is_hidden()
    page.goto(server + "#nonsense")
    assert page.locator("#view-whynow").is_visible()
    page.goto(server + "#inside")
    page.wait_for_load_state("networkidle")
    assert page.locator("#view-inside").is_visible()
    assert errors == [] and foreign == []
    page.close()


def test_focus_moves_to_the_view_heading(server, browser):
    page, _, _ = _load(browser, server)
    page.get_by_role("button", name="Start the demo").click()
    focused = page.evaluate(
        "document.activeElement.tagName + ':' + document.activeElement.textContent"
    )
    assert focused == "H2:Prepare the contract"
    page.get_by_role("button", name="Why now").click()
    assert page.evaluate("document.activeElement.id") == "whynow-title"
    page.close()


def test_d_opens_the_live_demo_from_why_now(server, browser):
    page, errors, foreign = _load(browser, server)
    assert page.locator("#view-whynow").is_visible()
    page.keyboard.press("d")
    assert page.url.endswith("#demo")
    assert page.locator("#view-demo").is_visible() and page.locator("#view-whynow").is_hidden()
    assert page.evaluate("document.activeElement.textContent") == "Prepare the contract"
    assert errors == [] and foreign == []
    page.close()


def test_space_scrolls_the_why_now_timeline(server, browser):
    page, _, _ = _load(browser, server)
    # Measure the real scroll container: the document scroller on this view.
    scroller = "document.scrollingElement"
    assert page.evaluate(f"{scroller}.scrollHeight > {scroller}.clientHeight")
    assert page.evaluate(f"{scroller}.scrollTop") == 0
    page.keyboard.press("Space")
    page.wait_for_function(f"{scroller}.scrollTop > 0")
    assert page.locator("#view-demo").is_hidden()
    # Same after arriving with the heading focused (as when pressing W from another view).
    page.keyboard.press("c")
    page.keyboard.press("w")
    assert page.evaluate("document.activeElement.id") == "whynow-title"
    page.evaluate(f"{scroller}.scrollTop = 0")
    page.keyboard.press("Space")
    page.wait_for_function(f"{scroller}.scrollTop > 0")
    assert page.locator("#view-demo").is_hidden()
    page.close()
