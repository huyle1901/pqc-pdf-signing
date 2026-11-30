"""Browser test of the sample-document picker (story step 1)."""

from __future__ import annotations

import pytest

from ._helpers import idle, open_demo, watch

pytest.importorskip("playwright.sync_api")


def _load(page) -> None:
    page.get_by_role("button", name="Load sample").click()
    idle(page)


def test_sample_picker_story(server, browser):
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    console_errors, foreign_requests = watch(page)
    page.goto(server)
    page.wait_for_load_state("networkidle")
    open_demo(page)
    assert page.get_by_text("Sample data", exact=True).is_visible()
    assert page.locator("#recording-badge").is_hidden()

    assert page.get_by_role("button", name="Load sample").is_disabled()
    page.select_option("#sample", "report")
    assert page.get_by_role("button", name="Load sample").is_enabled()
    assert "Quarterly" not in page.inner_text("#doc-meta")  # choosing alone loads nothing
    _load(page)
    page.wait_for_selector("#page-text .page")
    assert page.inner_text("#doc-meta").startswith("Sample: ")
    assert "Quarterly" in page.inner_text("#doc-meta")

    page.select_option("#sample", "signed")
    _load(page)
    page.get_by_role("button", name="Verify as Bob").click()
    idle(page)
    assert page.inner_text("#seal-label") != "VALID"

    page.select_option("#sample", "not-a-pdf")
    _load(page)
    assert "not a PDF" in page.inner_text("[data-step=contract] .error")

    assert console_errors == [] or all("400" in e for e in console_errors)
    assert foreign_requests == []
    page.close()
